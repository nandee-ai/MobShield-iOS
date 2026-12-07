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

import XCTest
@testable import MobShieldCore

final class CompletedPostureTests: XCTestCase {
    override func tearDown() async throws {
        await MobShield.shared.resetForTests()
    }

    func testCompletedPosture_isNilUntilAWaveCompletes() async {
        let engine = MobShieldEngine(
            config: MobShieldConfig(),
            listener: SilentListener(),
            resolveModules: { [] },
            signalSetVersion: MobShield.signalSetVersion,
            selfCheck: { 1 }
        )
        XCTAssertNil(engine.completedPosture())

        engine.start()
        for _ in 0..<100 where engine.completedPosture() == nil {
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(true, engine.completedPosture()?.state.running)

        engine.stop()
        XCTAssertNil(engine.completedPosture())
    }

    func testCurrentReport_withChallenge_throwsWhenNoScanHasCompleted() {
        let shield = MobShield.shared
        shield.stop()
        XCTAssertThrowsError(try shield.currentReport(challenge: Data(repeating: 7, count: 32))) { error in
            XCTAssertEqual(MobShieldReportError.noCompletedScan, error as? MobShieldReportError)
        }
    }
}

private final class SilentListener: MobShieldListener, @unchecked Sendable {
    func onThreat(_ event: ThreatEvent) {}
    func onAllChecksFinished(_ events: [ThreatEvent]) {}
}
