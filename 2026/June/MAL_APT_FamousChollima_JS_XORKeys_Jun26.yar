rule MAL_APT_FamousChollima_JS_XORKeys_Jun26 {
    meta:
        description = "Detects hardcoded XOR decryption keys unique to the Famous Chollima blockchain loader"
        author = "Thant Zin Win"
        date = "2026-06-07"
        modified = "2026-06-07"
        reference = "https://socket.dev/blog/famous-chollima-targets-php-developers-through-compromised-packagist-package"
        mitre_attck = "T1027, T1059.007"
        tags = "FamousChollima, ContagiousInterview, DPRK"
        score = 95

    strings:
        // ascii wide catches both UTF-8/ASCII on disk and UTF-16 encoded variants
        $x1 = "2[gWfGj;<:-93Z^C" ascii wide
        $x2 = "m6:tTh^D)cBz?NM]" ascii wide

    condition:
        // JS loaders dropping raw XOR keys are rarely over 5MB
        filesize < 5MB
        and 1 of ($x*)
}
