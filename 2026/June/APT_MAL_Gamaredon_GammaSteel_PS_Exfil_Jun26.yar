rule APT_MAL_Gamaredon_GammaSteel_PS_Exfil_Jun26 {
    meta:
        description = "Detects GammaSteel exfiltration patterns: S3-compatible cloud uploads with MD5 deduplication, Dead Drop Resolver queries for C2 credential recovery, and VBScript backdoor execution from C2 HTTP responses"
        author = "Thant Zin Win"
        date = "2026-06-10"
        reference = "https://blog.sekoia.io/fsbs-matryoshka-3-3-gamaredons-gifts-that-keeps-unpacking-gammasteel/"
        score = 80
        tags = "gamaredon, gammasteel, uac-0010, apt, russia, ukraine"
        mitre_attck = "T1567.002, T1041, T1102.001, T1059.005, T1036"

    strings:
        // Primary S3 exfiltration provider (Tebi.io — chosen for shutdown timing)
        $a1 = "tebi.io" ascii wide nocase

        // MD5 deduplication — unique to GammaSteel's exfil tracking logic
        $a2 = "Get-FileHash" ascii wide nocase

        // Alternative S3 providers configured via DDR credentials
        $s1 = "wasabisys.com" ascii wide nocase
        $s2 = "i3storage.com" ascii wide nocase

        // Dead Drop Resolver platforms hardcoded in stealer
        $s3 = "telegra.ph" ascii wide nocase
        $s4 = "rentry.co" ascii wide nocase
        $s5 = "write.as" ascii wide nocase
        $s6 = "mastodon.social" ascii wide nocase

        // VBScript backdoor: execute C2 response content via wscript from temp file
        $s7 = "//e:vbscript" ascii wide nocase
        $s8 = "GetTempFileName" ascii wide nocase

        // VBScript preamble injected at top of C2 response payload before Execute() block
        $s9 = "On Error Resume Next" ascii wide nocase

    condition:
        filesize < 2MB
        and (
            ($a1 and $a2)                              // S3 upload with dedup tracking
            or ($a1 and 1 of ($s3, $s4, $s5, $s6))    // S3 + DDR recovery logic
            or ($s7 and $s8 and $s9)                   // VBScript backdoor execution
            or 3 of ($s3, $s4, $s5, $s6)              // Multiple DDR platforms hardcoded
        )
}
