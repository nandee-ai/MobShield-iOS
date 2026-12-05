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

import MachO
@testable import MobShieldDetectIntegrity
import XCTest

final class MachOImageReaderTests: XCTestCase {
    func testSignatureRange_insideLinkedit_isReturned() {
        let range = MachOImageReader.signatureRange(dataCommand(offset: 1_100, size: 200), in: linkedit(fileSize: 500))
        XCTAssertEqual(100, range?.offset)
        XCTAssertEqual(200, range?.count)
    }

    func testSignatureRange_outsideLinkedit_isNil() {
        XCTAssertNil(MachOImageReader.signatureRange(dataCommand(offset: 900, size: 10), in: linkedit(fileSize: 500)))
        XCTAssertNil(MachOImageReader.signatureRange(dataCommand(offset: 1_400, size: 200), in: linkedit(fileSize: 500)))
        XCTAssertNil(MachOImageReader.signatureRange(dataCommand(offset: 1_100, size: 200), in: linkedit(fileSize: 500, vmSize: 150)))
        XCTAssertNil(MachOImageReader.signatureRange(
            dataCommand(offset: 10, size: 10),
            in: linkedit(fileOffset: UInt64.max - 4, fileSize: 500)
        ))
    }

    func testRead_commandSmallerThanItsStructure_isIgnored() {
        var bytes = [UInt8](repeating: 0, count: MemoryLayout<mach_header_64>.size + 16)
        bytes.withUnsafeMutableBytes { raw in
            var header = mach_header_64()
            header.magic = MH_MAGIC_64
            header.ncmds = 1
            header.sizeofcmds = 16
            raw.storeBytes(of: header, as: mach_header_64.self)
            let command = load_command(cmd: UInt32(LC_SEGMENT_64), cmdsize: 16)
            raw.storeBytes(of: command, toByteOffset: MemoryLayout<mach_header_64>.size, as: load_command.self)
        }
        let image = bytes.withUnsafeBytes { MachOImageReader.read($0.baseAddress!, slide: 0) }
        XCTAssertNotNil(image)
        XCTAssertNil(image?.codeSignature)
    }

    func testRead_commandPastTheEndOfTheCommands_isRejected() {
        var bytes = [UInt8](repeating: 0, count: MemoryLayout<mach_header_64>.size + 16)
        bytes.withUnsafeMutableBytes { raw in
            var header = mach_header_64()
            header.magic = MH_MAGIC_64
            header.ncmds = 2
            header.sizeofcmds = 16
            raw.storeBytes(of: header, as: mach_header_64.self)
            let command = load_command(cmd: UInt32(LC_UUID), cmdsize: 16)
            raw.storeBytes(of: command, toByteOffset: MemoryLayout<mach_header_64>.size, as: load_command.self)
        }
        XCTAssertNil(bytes.withUnsafeBytes { MachOImageReader.read($0.baseAddress!, slide: 0) })
    }

    private func dataCommand(offset: UInt32, size: UInt32) -> linkedit_data_command {
        linkedit_data_command(
            cmd: UInt32(LC_CODE_SIGNATURE),
            cmdsize: UInt32(MemoryLayout<linkedit_data_command>.size),
            dataoff: offset,
            datasize: size
        )
    }

    private func linkedit(fileOffset: UInt64 = 1_000, fileSize: UInt64, vmSize: UInt64? = nil) -> segment_command_64 {
        var segment = segment_command_64()
        segment.fileoff = fileOffset
        segment.filesize = fileSize
        segment.vmsize = vmSize ?? fileSize
        return segment
    }
}
