/*
 * Copyright 2025 MobShield Contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "mobshield_hook_checks.h"

#include <TargetConditionals.h>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <objc/runtime.h>

#if __has_include(<ptrauth.h>)
#include <ptrauth.h>
#endif

namespace {
void write_evidence(char* evidence, int evidence_len, const char* class_name, const char* selector_name) {
    if (evidence != nullptr && evidence_len > 0) {
        std::snprintf(evidence, static_cast<size_t>(evidence_len), "class=%s sel=%s", class_name, selector_name);
    }
}

#if !TARGET_OS_SIMULATOR
// An implementation is expected in the image that defines its class, or in a system image.
bool is_in_expected_image(Class clazz, IMP imp) {
    void* address = reinterpret_cast<void*>(imp);
#if __has_feature(ptrauth_calls)
    address = ptrauth_strip(address, ptrauth_key_function_pointer);
#endif
    Dl_info info;
    if (dladdr(address, &info) == 0 || info.dli_fname == nullptr) {
        return false;
    }
    const char* class_image = class_getImageName(clazz);
    if (class_image != nullptr && std::strcmp(class_image, info.dli_fname) == 0) {
        return true;
    }
    return _dyld_shared_cache_contains_path(info.dli_fname);
}
#endif

int check_method(
    const char* class_name,
    const char* selector_name,
    unsigned long long expected_imp,
    int has_expected_imp,
    char* evidence,
    int evidence_len) {
    if (class_name == nullptr || selector_name == nullptr) {
        return MOBSHIELD_HOOK_UNAVAILABLE;
    }
    Class clazz = objc_getClass(class_name);
    if (clazz == nullptr) {
        return MOBSHIELD_HOOK_UNAVAILABLE;
    }
    SEL sel = sel_registerName(selector_name);
    Method method = class_getInstanceMethod(clazz, sel);
    if (method == nullptr) {
        method = class_getClassMethod(clazz, sel);
    }
    if (method == nullptr) {
        return MOBSHIELD_HOOK_UNAVAILABLE;
    }
    const IMP imp = method_getImplementation(method);
    if (has_expected_imp != 0) {
        if ((unsigned long long)(uintptr_t)imp != expected_imp) {
            write_evidence(evidence, evidence_len, class_name, selector_name);
            return MOBSHIELD_HOOK_DETECTED;
        }
        return MOBSHIELD_HOOK_OK;
    }

#if TARGET_OS_SIMULATOR
    // Simulator system frameworks are loaded from the runtime root, so the image rule does not apply.
    return MOBSHIELD_HOOK_UNAVAILABLE;
#else
    if (!is_in_expected_image(clazz, imp)) {
        write_evidence(evidence, evidence_len, class_name, selector_name);
        return MOBSHIELD_HOOK_DETECTED;
    }
    return MOBSHIELD_HOOK_OK;
#endif
}

int check_all(const mobshield_hook_swizzle_baseline* entries, int count, char* evidence, int evidence_len) {
    int checked = 0;
    for (int i = 0; i < count; ++i) {
        const int code = check_method(
            entries[i].class_name,
            entries[i].selector,
            entries[i].expected_imp,
            entries[i].has_expected_imp,
            evidence,
            evidence_len);
        if (code == MOBSHIELD_HOOK_DETECTED) {
            return code;
        }
        if (code == MOBSHIELD_HOOK_OK) {
            ++checked;
        }
    }
    return checked > 0 ? MOBSHIELD_HOOK_OK : MOBSHIELD_HOOK_UNAVAILABLE;
}
}  // namespace

int mobshield_hook_method_swizzle_detect(char* evidence, int evidence_len) {
    mobshield_hook_swizzle_baseline baselines[MOBSHIELD_HOOK_MAX_SWIZZLE];
    const int count = mobshield_hook_copy_swizzle_baselines(baselines, MOBSHIELD_HOOK_MAX_SWIZZLE);
    if (count > 0) {
        return check_all(baselines, count, evidence, evidence_len);
    }

    static const mobshield_hook_swizzle_baseline k_defaults[] = {
        {"NSString", "isEqualToString:", 0, 0},
        {"NSArray", "objectAtIndex:", 0, 0},
        {"NSDictionary", "objectForKey:", 0, 0},
        {"NSURL", "initWithString:", 0, 0},
    };
    return check_all(k_defaults, static_cast<int>(sizeof(k_defaults) / sizeof(k_defaults[0])), evidence, evidence_len);
}
