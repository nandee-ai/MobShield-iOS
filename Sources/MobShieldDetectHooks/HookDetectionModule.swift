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

import Foundation
#if canImport(MobShieldCore)
import MobShieldCore
#endif

/// Detects Frida, Substrate, and related hook frameworks on iOS.
public struct HookDetectionModule: DetectionModule {
    public typealias NativeChecker = HookNativeChecking.Type

    private let detectionTuning: [String: SignalTuning]
    private let nativeChecker: NativeChecker
    private let configureBaselines: @Sendable () -> Void

    public let name = "hooks"
    public let criticality = 85

    /// - Parameter nativeTimeoutMs: Unused; kept for source compatibility. Native checks run to completion.
    public init(
        config: MobShieldConfig = MobShieldConfig(),
        detectionTuning: [String: SignalTuning]? = nil,
        nativeTimeoutMs: Int = 50,
        nativeChecker: NativeChecker = HookNativeBridge.self,
        configureBaselines: (@Sendable () -> Void)? = nil
    ) {
        self.detectionTuning = detectionTuning ?? config.detectionTuning
        self.nativeChecker = nativeChecker
        if let configureBaselines {
            self.configureBaselines = configureBaselines
        } else {
            let prologue = config.hookPrologueBaselines
            let swizzle = config.hookSwizzleBaselines
            self.configureBaselines = {
                nativeChecker.configureBaselines(prologue: prologue, swizzle: swizzle)
            }
        }
    }

    public func scan() async -> [Signal] {
        configureBaselines()
        return await withTaskGroup(of: [Signal].self) { group in
            group.addTask { await self.runCheck(HookSignalDefaults.machRegion) { self.nativeChecker.machRegionInspect() } }
            group.addTask { await self.runCheck(HookSignalDefaults.prologue) { self.nativeChecker.functionPrologueInspect() } }
            group.addTask { await self.runCheck(HookSignalDefaults.fridaMaps) { self.nativeChecker.fridaArtifactScan() } }
            group.addTask { await self.runCheck(HookSignalDefaults.fridaThread) { self.nativeChecker.fridaThreadScan() } }
            group.addTask { await self.runCheck(HookSignalDefaults.fridaSymbols) { self.nativeChecker.fridaSymbolScan() } }
            group.addTask { await self.runCheck(HookSignalDefaults.fridaPort) { self.nativeChecker.fridaPortProbe() } }
            group.addTask { await self.runCheck(HookSignalDefaults.dyldInsert) { self.nativeChecker.dyldEnvironmentScan() } }
            group.addTask { await self.runCheck(HookSignalDefaults.methodSwizzle) { self.nativeChecker.methodSwizzleDetect() } }

            var signals: [Signal] = []
            for await batch in group {
                signals.append(contentsOf: batch)
            }
            return signals
        }
    }

    private func runCheck(
        _ signalName: String,
        block: @escaping @Sendable () -> HookNativeCheckResult
    ) async -> [Signal] {
        // Each check runs to completion, so a result is never discarded.
        let result = block()
        return Self.toSignals(signalName: signalName, result: result, tuning: detectionTuning)
    }

    private static func toSignals(
        signalName: String,
        result: HookNativeCheckResult,
        tuning: [String: SignalTuning]
    ) -> [Signal] {
        guard result.code == HookNativeBridge.resultDetected else {
            return []
        }
        return [
            HookSignalDefaults.buildSignal(
                name: signalName,
                evidence: ["detail": result.evidence],
                tuning: tuning
            ),
        ]
    }
}
