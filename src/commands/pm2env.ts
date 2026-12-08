import { spawnSync } from "node:child_process";
import { expectPositionals, flag, parseArgs, parseFields } from "../args.js";
import type { CommandContext } from "../context.js";
import { axiError, usageError } from "../errors.js";
import { shapeOf } from "../env.js";
import { isRevealKey, loadPolicy } from "../policy.js";
import { block, helpBlock, out } from "../render.js";

export const PM2_ENV_HELP = `usage: secrets-axi pm2-env [<host>] [--app <name|id>] [--sudo-user <user>] [--pm2 <path>] [--fields name,shape|all]
The environment of pm2 apps without the values: \`pm2 jlist\` runs here or on <host> over ssh, and only names, shapes and Reveal Key values are printed. Without --app: one row per app with its variable count.
--pm2 <path>: the pm2 to run (e.g. an nvm install); its Node bin directory is put first on PATH. --sudo-user <user>: run pm2 as that user (\`sudo -n -u\`), for apps owned by another account
examples[3]:
  secrets-axi pm2-env
  secrets-axi pm2-env prod1 --sudo-user wapuser --pm2 /home/wapuser/.nvm/versions/node/v9.9.0/bin/pm2
  secrets-axi pm2-env prod1 --sudo-user wapuser --app email-service
`;

const FIELDS = ["name", "shape"] as const;

export interface App {
  id: string;
  name: string;
  status: string;
  env: Record<string, string>;
  /** The app's working directory (`pm_cwd`), when pm2 reports one. */
  cwd?: string;
}

export function shellWord(s: string): string {
  return /^[A-Za-z0-9_./~@:+=,-]+$/.test(s) ? s : `'${s.replace(/'/g, `'\\''`)}'`;
}

/** The Node bin directory next to a pm2 install, so its `#!/usr/bin/env node` finds the right Node. */
export function nodeBinDir(pm2: string): string | undefined {
  return pm2.match(/^(.*)\/lib\/node_modules\/pm2\/bin\/pm2$/)?.[1]?.concat("/bin") ?? pm2.match(/^(.*\/bin)\/pm2$/)?.[1];
}

/** Shell line that prints `pm2 jlist`; the same line runs locally under `sh -c` or remotely over ssh. */
export function jlistLine(pm2?: string, sudoUser?: string): string {
  const dir = pm2 ? nodeBinDir(pm2) : undefined;
  const sudo = sudoUser ? `sudo -n -u ${shellWord(sudoUser)} ` : "";
  const env = dir ? `env PATH=${shellWord(dir)}:"$PATH" ` : sudoUser ? `env PATH="$PATH" ` : "";
  return `${sudo}${env}${pm2 ? shellWord(pm2) : "pm2"} jlist`;
}

/** Apps of a `pm2 jlist` output; pm2 may print warnings before the JSON. */
export function parseJlist(text: string): App[] {
  const start = text.indexOf("[");
  const end = text.lastIndexOf("]");
  let list: unknown;
  try {
    list = start >= 0 && end > start ? JSON.parse(text.slice(start, end + 1)) : undefined;
  } catch {
    list = undefined;
  }
  if (!Array.isArray(list)) throw axiError("pm2 jlist printed no JSON app list", "RUN_FAILED", ["Check `pm2 ls` works for that user; pass --pm2 <path> for a pm2 outside PATH"]);
  return list.map((raw) => {
    const p = (raw ?? {}) as Record<string, unknown>;
    const pm2Env = (p.pm2_env ?? {}) as Record<string, unknown>;
    // Older pm2 versions flatten the variables into pm2_env next to pm2's own (lowercase) fields.
    const nested = pm2Env.env && typeof pm2Env.env === "object";
    const source = (nested ? pm2Env.env : pm2Env) as Record<string, unknown>;
    const key = nested ? /^[A-Za-z_][A-Za-z0-9_]*$/ : /^(?=[^a-z]*[A-Z])[A-Za-z_][A-Za-z0-9_]*$/;
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(source)) if (typeof v === "string" && key.test(k)) env[k] = v;
    const cwd = typeof pm2Env.pm_cwd === "string" && pm2Env.pm_cwd !== "" ? { cwd: pm2Env.pm_cwd } : {};
    return { id: String(p.pm_id ?? pm2Env.pm_id ?? "?"), name: String(p.name ?? pm2Env.name ?? "?"), status: String(pm2Env.status ?? "?"), env, ...cwd };
  });
}

/** stdout of the jlist line. Errors never echo the output: it holds every value. */
export function runJlist(host: string | undefined, line: string, sudoUser?: string): string {
  const [cmd, args] = host ? ["ssh", ["-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "--", host, line]] : ["sh", ["-c", line]];
  const r = spawnSync(cmd, args as string[], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], maxBuffer: 64 * 1024 * 1024, timeout: 30_000 });
  if (r.status === 0) return r.stdout;
  if ((r.error as NodeJS.ErrnoException | undefined)?.code === "ENOENT") throw axiError(`${cmd} not found`, "RUN_FAILED");
  const stderr = r.stderr ?? "";
  const where = host ?? "this machine";
  if (host && r.status === 255) throw axiError(`ssh to ${host} failed`, "RUN_FAILED", [`Check \`ssh ${host} true\` works without a prompt (secrets-axi runs ssh with BatchMode)`]);
  if (/password is required|not allowed|sudoers/i.test(stderr)) throw axiError(`sudo -n -u ${sudoUser} refused on ${where}`, "RUN_FAILED", ["The ssh user needs passwordless sudo to that user"]);
  if (r.status === 127 || /not found|no such file/i.test(stderr)) throw axiError(`pm2 not found on ${where}`, "NOT_FOUND", ["Pass --pm2 <path> (e.g. ~/.nvm/versions/node/<v>/bin/pm2 of the app user)"]);
  throw axiError(`pm2 jlist on ${where} failed (exit ${r.status ?? "?"})`, "RUN_FAILED");
}

/** `<host>:<app>` or a local `<app>`; the host is checked like `pm2-env <host>`. */
export function parsePm2App(spec: string): { host?: string; app: string } {
  const at = spec.indexOf(":");
  const host = at < 0 ? undefined : spec.slice(0, at);
  const app = at < 0 ? spec : spec.slice(at + 1);
  if (app === "" || (host !== undefined && !/^[A-Za-z0-9_.@-]+$/.test(host))) {
    throw usageError(`--pm2-app must be [<host>:]<app> (got '${spec}')`, ["Run `secrets-axi pm2-env <host>` for the app names"]);
  }
  return host === undefined ? { app } : { host, app };
}

export function findApp(apps: App[], name: string, host: string | undefined, listCommand: string): App {
  const app = apps.find((a) => a.name === name) ?? apps.find((a) => a.id === name);
  if (!app) throw axiError(`no pm2 app '${name}' on ${host ?? "this machine"}`, "NOT_FOUND", [`Run \`${listCommand}\` for the app list`]);
  return app;
}

/**
 * The script a Guarded Run feeds to `sh -s`: the values travel on stdin, never in an argv or the process list.
 * The pm2's Node goes first on PATH, the app's directory is the working directory, and the command runs without a shell.
 */
export function pm2Script(env: ReadonlyMap<string, string>, command: readonly string[], opts: { pm2?: string; cwd?: string } = {}): string {
  const quote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`;
  const lines = [...env].map(([k, v]) => `export ${k}=${quote(v)}`);
  const dir = opts.pm2 ? nodeBinDir(opts.pm2) : undefined;
  if (dir) lines.push(`export PATH=${quote(dir)}:"$PATH"`);
  if (opts.cwd) lines.push(`cd ${quote(opts.cwd)} || exit 1`);
  lines.push(`exec ${command.map((w) => quote(w)).join(" ")}`);
  return `${lines.join("\n")}\n`;
}

/** The process that runs `pm2Script`: `sh -s` here or over ssh, as `--sudo-user` when given. */
export function pm2Shell(host: string | undefined, sudoUser?: string): string[] {
  const sh = sudoUser ? ["sudo", "-n", "-u", sudoUser, "sh", "-s"] : ["sh", "-s"];
  return host ? ["ssh", "-T", "-o", "BatchMode=yes", "-o", "LogLevel=ERROR", "--", host, sh.map(shellWord).join(" ")] : sh;
}

export async function pm2EnvCommand(args: string[], ctx: CommandContext): Promise<string> {
  const parsed = parseArgs(args, [{ name: "--app" }, { name: "--sudo-user" }, { name: "--pm2" }, { name: "--fields" }], "secrets-axi pm2-env");
  if (parsed.positionals.length > 1) expectPositionals(parsed, 1, "secrets-axi pm2-env [<host>]");
  const host = parsed.positionals[0];
  if (host !== undefined && !/^[A-Za-z0-9_.@-]+$/.test(host)) throw usageError(`not an ssh host: ${host}`);
  const sudoUser = flag(parsed, "--sudo-user");
  const pm2 = flag(parsed, "--pm2");
  const appArg = flag(parsed, "--app");
  const chosen = parseFields(flag(parsed, "--fields"), FIELDS);
  const fields = (chosen.length > 0 ? ["name", ...chosen.filter((f) => f !== "name")] : ["name", "shape"]) as Array<(typeof FIELDS)[number]>;

  const apps = parseJlist(runJlist(host, jlistLine(pm2, sudoUser), sudoUser));
  const target = [host, sudoUser && `--sudo-user ${shellWord(sudoUser)}`, pm2 && `--pm2 ${shellWord(pm2)}`].filter(Boolean).join(" ");
  const self = `secrets-axi pm2-env${target ? ` ${target}` : ""}`;

  if (appArg === undefined) {
    return out(
      block({ host: host ?? "local", apps: apps.map((a) => ({ id: a.id, name: a.name, status: a.status, vars: Object.keys(a.env).length })) }),
      helpBlock(apps.length > 0 ? [`Run \`${self} --app <name>\` for an app's variable names, shapes and Reveal Key values`] : ["No pm2 apps for this user; pass --sudo-user <owner> for apps of another account"]),
    );
  }
  const app = findApp(apps, appArg, host, self);
  const { policy } = loadPolicy(ctx.cwd, { userPath: ctx.userPolicyPath, home: ctx.home });
  const rows = Object.entries(app.env).map(([name, value]) => ({ name, shape: shapeOf(value) }));
  const revealed: Record<string, string> = {};
  for (const [name, value] of Object.entries(app.env)) if (isRevealKey(name, policy)) revealed[name] = value;
  return out(
    block({
      host: host ?? "local",
      app: app.name,
      status: app.status,
      keys: rows.map((r) => Object.fromEntries(fields.map((f) => [f, r[f]]))),
      ...(Object.keys(revealed).length > 0 ? { revealed } : {}),
    }),
    helpBlock(["Reveal more names with `secrets-axi policy add reveal <NAME>`; values of other keys are never printed"]),
  );
}
