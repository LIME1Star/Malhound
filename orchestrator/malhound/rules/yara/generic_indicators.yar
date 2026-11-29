// MALHOUND default indicator rules (yaralite subset).
// These flag common artifacts; a match is an indicator, never proof.

rule embedded_pe : packing {
    meta:
        description = "Embedded MZ/PE signature beyond the file's own header (offset > 0)"
        author = "malhound"
    strings:
        $mz = { 4D 5A 90 00 }
        $mz2 = { 4D 5A ?? ?? 50 45 }
    condition:
        uint16(0) == 0x5A4D and any of ($mz*) in (1..filesize)
}

rule upx_section_names : packing {
    meta:
        description = "UPX packer section names present"
        author = "malhound"
    strings:
        $a = "UPX0"
        $b = "UPX1"
        $c = ".aspack" nocase
    condition:
        any of them
}

rule shellcode_apis_bytes : shellcode {
    meta:
        description = "Common shellcode byte patterns (PEB walk / call-pop). PEB-access bytes also appear in legitimate compiler CRT code; treat as weak indicator only."
        author = "malhound"
    strings:
        $callpop = { E8 00 00 00 00 5? }
        $peb32 = { 64 A1 30 00 00 00 }
        $peb64 = { 65 48 8B 04 25 60 00 00 00 }
    condition:
        any of them
}

rule suspicious_url_scheme : network {
    meta:
        description = "Hardcoded URL with an IP literal host"
        author = "malhound"
    strings:
        $u = /https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/ nocase
    condition:
        any of them
}
