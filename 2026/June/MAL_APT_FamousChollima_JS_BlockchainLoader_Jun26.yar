import "hash"

rule MAL_APT_FamousChollima_JS_BlockchainLoader_Jun26 {
    meta:
        description = "Detects Famous Chollima JavaScript blockchain dead drop loader hidden in config files with TRON/Aptos C2 infrastructure"
        author = "Thant Zin Win"
        date = "2026-06-07"
        reference = "https://socket.dev/blog/famous-chollima-targets-php-developers-through-compromised-packagist-package"
        hash = "96afdba882046385242cbed46871e41147c8055c5d9eff7460847b2c01a77dc3"
        mitre_attck = "T1059.007, T1102.001, T1105, T1027"
        tags = "FamousChollima, ContagiousInterview, DPRK, BeaverTail, DEVPopper"
        score = 90

    strings:
        // Highly specific — campaign markers (prone to rot, but high-fidelity on current variants)
        $x1 = "global['!']='9-0264-2'"
        $x2 = "global['_V']='A9-0264-2'"
        $x3 = "_$_1e42"
        $x4 = "rmcej%otb%"

        // Grouped — blockchain C2 infrastructure
        $s1 = "trongrid.io" nocase ascii wide
        $s2 = "aptoslabs.com" nocase ascii wide
        $s3 = "eth_getTransactionByHash" ascii wide
        $s4 = "bsc-dataseed" nocase ascii wide
        $s5 = "windowsHide" ascii wide
        $s6 = "xorDecrypt" ascii wide

        // Pre-selection — JavaScript loader context (regex handles whitespace variants)
        $a1 = /['"]child_process['"]/
        $a2 = /eval\s*\(/

        // Obfuscation structure — catches packed payloads where cleartext strings are hidden
        $obf1 = /var\s+_[0-9a-zA-Z]{4,6}\s*=\s*\[/
        $obf2 = "String.fromCharCode"

    condition:
        filesize < 10MB
        and (
            1 of ($x*)
            or (
                $a1
                and $a2
                and 2 of ($s*)
            )
            or (
                // Obfuscated variant: execution mechanism intact but C2 strings are packed
                $a1
                and $a2
                and all of ($obf*)
            )
        )
}
