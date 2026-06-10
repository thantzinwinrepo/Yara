rule APT_MAL_Gamaredon_GammaSteel_PS_Behavior_Jun26 {
    meta:
        description = "Detects GammaSteel behavioral patterns across three branches: exact campaign marker, cleartext DPAPI+registry staging with behavioral indicators, and obfuscation-resilient structural patterns (XOR+Base64+ScriptBlock) that survive recompile"
        author = "Thant Zin Win"
        date = "2026-06-10"
        reference = "https://blog.sekoia.io/fsbs-matryoshka-3-3-gamaredons-gifts-that-keeps-unpacking-gammasteel/"
        score = 85
        tags = "gamaredon, gammasteel, uac-0010, apt, russia, ukraine"
        mitre_attck = "T1059.001, T1112, T1027.013, T1025, T1005, T1120, T1547.001"

    strings:
        // Branch 1 — Campaign marker (will rot after recompile, catches now)
        $x1 = "Global\\assembly307" ascii wide

        // Anchor: unique staging registry path (present across builds)
        $a1 = "HKCU:\\Printers" ascii wide nocase

        // DPAPI session-bound encryption (no key = user-session binding)
        $a2 = "ConvertFrom-SecureString" ascii wide nocase

        // Branch 2 — Cleartext behavioral strings
        $s1 = "Register-WmiEvent" ascii wide nocase
        $s2 = "__InstanceCreationEvent" ascii wide
        $s3 = "DriveType = 2" ascii wide
        $s4 = "IO.FileSystemWatcher" ascii wide nocase
        $s5 = "EnableRaisingEvents" ascii wide
        $s6 = "IncludeSubdirectories" ascii wide
        $s7 = "CurrentVersion\\Run" ascii wide nocase
        $s8 = "win32_userprofile" ascii wide nocase

        // Branch 3 — Obfuscation-resilient structural signatures (survive packing/recompile)
        // GammaSteel uses Base64 decode → XOR → DPAPI chain before registry staging
        $obf1 = /\[scriptblock\]::Create\s*\(/ nocase    // Dynamic scriptblock execution
        $obf2 = "-bxor" ascii wide nocase                // PowerShell XOR cipher operator
        $obf3 = /\[Convert\]::FromBase64String/ nocase   // Base64 decode stage

    condition:
        filesize < 2MB
        and (
            1 of ($x*)                          // Branch 1: exact campaign marker
            or (
                $a1 and $a2                     // Branch 2: HKCU\Printers + DPAPI staging
                and 2 of ($s*)                  // + at least 2 cleartext behavioral indicators
            )
            or (
                $a1                             // Branch 3: HKCU\Printers anchor
                and all of ($obf*)              // + full obfuscation chain (XOR+Base64+ScriptBlock)
            )
        )
}
