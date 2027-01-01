import { promises } from "node:fs";
import path from "node:path";
import { getAsset, isSea } from "node:sea";
import * as frida from "frida";

// the platform hook script owns the config schema, see frida/hook/common/config.ts
type HookConfig = { Version: number } & Record<string, unknown>;

// everything under frida/ that belongs to the current platform
type Resources = {
    // bundled frida/hook/<platform>.ts
    hook: string;
    // frida/autodetect/<platform>.js
    autodetect?: string;
    // frida/config/<platform>/addresses.<version>.json, by version
    configs: Record<string, HookConfig>;
};

const RESOURCES_ASSET = "resources.json";

// resources belong to a platform *and* an arch: the hook script depends on the
// ABI, and the configs are offsets into one build of WeChatAppEx. The platforms
// that only ever supported one arch kept their original names.
const TARGETS: Record<string, string> = {
    "win32-x64": "win32",
    "linux-x64": "linux",
    "linux-arm64": "linux-arm64",
    "darwin-arm64": "darwin",
};

const current_target = (): string => {
    const target = `${process.platform}-${process.arch}`;
    const name = TARGETS[target];
    if (name === undefined) {
        throw new Error(`Unsupported platform: ${target}`);
    }
    return name;
};

// collect resources from the source tree
const collect_resources = async (projectRoot: string): Promise<Resources> => {
    const fridaRoot = path.join(projectRoot, "frida");
    const target = current_target();

    let hook: string;
    try {
        hook = await new frida.Compiler().build(
            path.join(fridaRoot, "hook", `${target}.ts`),
            {
                projectRoot,
                typeCheck: frida.TypeCheckMode.None,
                sourceMaps: frida.SourceMaps.Omitted,
            },
        );
    } catch (e) {
        throw new Error(`[frida] unable to build hook script: ${e}`);
    }

    const autodetect = await promises
        .readFile(path.join(fridaRoot, "autodetect", `${target}.js`))
        .then((content) => content.toString())
        .catch(() => undefined);

    const configs: Resources["configs"] = {};
    const configRoot = path.join(fridaRoot, "config", target);
    // a target without any adapted build yet has no config directory at all
    const files = await promises.readdir(configRoot).catch(() => []);
    // `addresses.<version>.json`, anything else (`.old.json` backups, editor
    // leftovers) is not a config
    for (const file of files.filter((name) => /^addresses\.\d+\.json$/.test(name))) {
        const config: HookConfig = JSON.parse(
            (await promises.readFile(path.join(configRoot, file))).toString(),
        );
        configs[config.Version] = config;
    }

    return { hook, autodetect, configs };
};

// packaged builds carry the resources as an asset, see scripts/build.ts
const load_resources = async (): Promise<Resources> =>
    isSea()
        ? JSON.parse(getAsset(RESOURCES_ASSET, "utf8"))
        : collect_resources(path.join(__dirname, ".."));

export {
    HookConfig,
    Resources,
    RESOURCES_ASSET,
    collect_resources,
    load_resources,
};
