# iOS hook detection

MobShield hook detection (`MobShieldDetectHooks`) implements six native checks and maps signals to `HOOK_FRAMEWORK` threat events.

## Signals

| Signal | Technique | Default weight | Default confidence |
|--------|-----------|----------------|--------------------|
| `ios.hook.mach_region` | `vm_region_recurse_64` RWX anonymous regions | 70 | 75 |
| `common.hook.prologue` | First 16 bytes of native symbols | 80 | 90 |
| `common.hook.frida_maps` | Dyld image names (`FridaGadget`, `frida-agent`, etc.) | 75 | 85 |
| `ios.hook.frida_port` | TCP connect to `127.0.0.1:27042` and `:27043` (100ms timeout) | 30 | 50 |
| `ios.hook.dyld_insert` | `DYLD_INSERT_LIBRARIES`, `DYLD_FORCE_FLAT_NAMESPACE` | 65 | 70 |
| `ios.hook.method_swizzle` | Image that holds a method's implementation | 75 | 85 |

## Techniques

### Mach region inspect

Walks the task address space with `vm_region_recurse_64` and flags anonymous read-write-execute regions. JIT and some Simulator hosts produce false positives, so the check returns `UNAVAILABLE` on `TARGET_OS_SIMULATOR`.

### Function prologue inspect

Reads the first 16 bytes of configured symbols (default: `objc_msgSend`, `open`, `syscall`). When you supply hex baselines in `MobShieldConfig`, bytes must match. Otherwise MobShield flags ARM64 trampolines (`B` / `LDR`+`BR` patterns).

### Frida artifact scan

Uses `_dyld_get_image_name` to find Frida Gadget, agent, and Gum-related libraries.

### Frida port probe

Non-blocking `connect()` to Frida default ports. Low weight by design because ports are configurable.

### Dyld environment scan

Reads `DYLD_INSERT_LIBRARIES` and `DYLD_FORCE_FLAT_NAMESPACE`. Unavailable on Simulator builds where the variable may be set by the host toolchain.

### Method swizzle detect

Looks up the implementation of selected methods (by default `-[NSString isEqualToString:]`, `-[NSArray objectAtIndex:]`, `-[NSDictionary objectForKey:]` and `-[NSURL initWithString:]`) and reports one that is not in the image that defines its class or in a system image. An SDK in your app that replaces one of these methods is reported too; list your own methods in `hookSwizzleBaselines` to replace the defaults.

A baseline with `expectedImplementationHex` is compared to that address instead. Addresses change on every launch, so capture the value in the running process (for example at startup) rather than storing it in source.

The image rule is `UNAVAILABLE` on the Simulator.

## Baselines

Provide baselines via `MobShieldConfig`:

```swift
let config = try MobShieldConfig.make(
    hookPrologueBaselines: [
        HookPrologueBaseline(symbolName: "objc_msgSend", expectedBytesHex: "ff0301d1...")
    ],
    hookSwizzleBaselines: [
        HookSwizzleBaseline(className: "NSURLSession", selector: "dataTaskWithRequest:completionHandler:")
    ]
)
```

The personalize build phase does not fill these in; record them for your build and pass them in code. See [personalization.md](../personalization.md).

## Bypass notes

| Check | Common bypass |
|-------|----------------|
| `common.hook.prologue` | Frida Stalker and inline hooks that avoid rewriting the first 16 bytes |
| `ios.hook.method_swizzle` | Hooks on methods that are not in the watched list; inline hooks that leave the method table alone |
| `ios.hook.frida_port` | Custom port, host forwarding, or gadget mode without a listener |
| `common.hook.frida_maps` | Renamed dylibs, in-memory modules without dyld registration |
| `ios.hook.mach_region` | Hook frameworks that avoid RWX anonymous mappings |

## App Store notes

`DYLD_INSERT_LIBRARIES` inspection is intended for enterprise or debug builds. App Store binaries should not ship with injection enabled. Port scanning is passive localhost TCP and is generally acceptable, but document it in your privacy policy if enabled.

## Registration

```swift
await HookDetectionRegistrar.register(config: mobShieldConfig)
```

Module name: `hooks`. Module criticality: `85`.
