// Linux arm64 (AAPCS64)
import { HookConfig, HookOptions } from "./common/config";
import { patchOnLoadStart } from "./common/loadstart";
import { patchLegacyCDPFilter } from "./common/cdpfilter";

// instructions an indirect call may land on where the binary is built with
// branch protection: any of BTI / BTI c / BTI j / BTI jc (HINT #32, #34, #36,
// #38), or a PACIASP / PACIBSP prologue, which doubles as a BTI c
const isLandingPad = (instruction: number) =>
    ((instruction & 0xffffff1f) >>> 0) === 0xd503241f ||
    instruction === 0xd503233f ||
    instruction === 0xd503237f;

// linux arm64:
//   std::string SendToClientFilter(this /*x0*/, const uint8_t* cbor /*x1*/,
//                                  size_t len /*x2*/)   // result via x8 (sret)
//   std::string CastToJson(span<uint8_t> /*x0, x1*/)    // result via x8 (sret)
// Both return by value, so x8 already holds the string CastToJson has to build,
// and the address it leaves in x0 is what the filter is expected to return:
// dropping `this` and tail calling it is enough.
// NativeCallback cannot see x8, so this has to be done in raw asm.
const replaceCDPFilter = (address: NativePointer, castToJson: NativePointer) => {
    if (Process.arch !== "arm64") {
        throw new Error(
            `the linux-arm64 hook requires arm64, got ${Process.arch}`,
        );
    }
    // the filter is called indirectly, so an entry that is a landing pad has
    // to stay one: the tail call needs no signed return address, a BTI is
    // enough to replace a PAC prologue as well
    const landingPad = isLandingPad(address.readU32());
    Memory.patchCode(address, 64, (code) => {
        const writer = new Arm64Writer(code, { pc: address });
        if (landingPad) {
            writer.putBti();
        }
        writer.putMovRegReg("x0", "x1");
        writer.putMovRegReg("x1", "x2");
        writer.putBranchAddress(castToJson);
        writer.flush();
    });
    send("[patch] CDP filter patched (sret tail call)");
};

rpc.exports = {
    install(config: HookConfig, options: HookOptions) {
        // the darwin thunk builds the result itself, which assumes the helper
        // appends to an existing string, unlike CastToJson
        if (config.CBORToJSONOffset) {
            throw new Error("CBORToJSONOffset is not supported on linux-arm64");
        }

        const base = Process.getModuleByName("WeChatAppEx").base;
        patchOnLoadStart(base.add(config.LoadStartHookOffset), config, options);

        const cdpFilter = base.add(config.CDPFilterHookOffset);
        if (config.CastToJsonHookOffset) {
            replaceCDPFilter(cdpFilter, base.add(config.CastToJsonHookOffset));
        } else {
            patchLegacyCDPFilter(cdpFilter);
        }
    },
};
