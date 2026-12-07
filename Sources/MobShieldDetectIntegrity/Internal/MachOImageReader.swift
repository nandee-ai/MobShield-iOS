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
import MachO

struct MachOImage {
    let codeSignature: Data?
    let isEncrypted: Bool?
}

enum MachOImageReader {
    static func mainExecutable() -> MachOImage? {
        for index in 0..<_dyld_image_count() {
            guard let header = _dyld_get_image_header(index),
                  header.pointee.magic == MH_MAGIC_64,
                  header.pointee.filetype == UInt32(MH_EXECUTE) else {
                continue
            }
            return read(UnsafeRawPointer(header), slide: _dyld_get_image_vmaddr_slide(index))
        }
        return nil
    }

    /// Walks the load commands of a 64-bit image mapped at `header`.
    static func read(_ header: UnsafeRawPointer, slide: Int) -> MachOImage? {
        let mach = header.loadUnaligned(as: mach_header_64.self)
        guard mach.magic == MH_MAGIC_64, let commands = loadCommands(header, mach) else {
            return nil
        }
        var signature: Data?
        if let signatureCommand = commands.signature, let linkedit = commands.linkedit,
           let range = signatureRange(signatureCommand, in: linkedit) {
            let address = UInt(bitPattern: slide) &+ UInt(linkedit.vmaddr) &+ UInt(range.offset)
            if let pointer = UnsafeRawPointer(bitPattern: address) {
                signature = Data(bytes: pointer, count: range.count)
            }
        }
        return MachOImage(codeSignature: signature, isEncrypted: commands.isEncrypted)
    }

    private struct LoadCommands {
        var linkedit: segment_command_64?
        var signature: linkedit_data_command?
        var isEncrypted: Bool?
    }

    /// Reads the commands this module uses; nil when a command does not fit in the command area.
    private static func loadCommands(_ header: UnsafeRawPointer, _ mach: mach_header_64) -> LoadCommands? {
        var result = LoadCommands()
        var offset = MemoryLayout<mach_header_64>.size
        let commandsEnd = offset + Int(mach.sizeofcmds)
        for _ in 0..<mach.ncmds {
            guard offset + MemoryLayout<load_command>.size <= commandsEnd else {
                return nil
            }
            let command = header.loadUnaligned(fromByteOffset: offset, as: load_command.self)
            let size = Int(command.cmdsize)
            guard size >= MemoryLayout<load_command>.size, offset + size <= commandsEnd else {
                return nil
            }
            switch command.cmd {
            case UInt32(LC_SEGMENT_64) where size >= MemoryLayout<segment_command_64>.size:
                let segment = header.loadUnaligned(fromByteOffset: offset, as: segment_command_64.self)
                if segmentName(segment) == "__LINKEDIT" {
                    result.linkedit = segment
                }
            case UInt32(LC_CODE_SIGNATURE) where size >= MemoryLayout<linkedit_data_command>.size:
                result.signature = header.loadUnaligned(fromByteOffset: offset, as: linkedit_data_command.self)
            case UInt32(LC_ENCRYPTION_INFO_64) where size >= MemoryLayout<encryption_info_command_64>.size:
                let info = header.loadUnaligned(fromByteOffset: offset, as: encryption_info_command_64.self)
                result.isEncrypted = info.cryptid != 0
            default:
                break
            }
            offset += size
        }
        return result
    }

    /// Offset and length of the signature inside `__LINKEDIT`, or nil when it does not fit in the segment.
    static func signatureRange(
        _ command: linkedit_data_command,
        in linkedit: segment_command_64
    ) -> (offset: UInt64, count: Int)? {
        let dataOffset = UInt64(command.dataoff)
        let dataSize = UInt64(command.datasize)
        guard dataOffset >= linkedit.fileoff else {
            return nil
        }
        let offset = dataOffset - linkedit.fileoff
        let available = min(linkedit.filesize, linkedit.vmsize)
        guard offset <= available, dataSize <= available - offset else {
            return nil
        }
        return (offset, Int(dataSize))
    }

    private static func segmentName(_ segment: segment_command_64) -> String {
        withUnsafeBytes(of: segment.segname) { raw in
            String(bytes: raw.prefix { $0 != 0 }, encoding: .utf8) ?? ""
        }
    }
}
