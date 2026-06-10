rule APT_MAL_Gamaredon_GammaSteel_PS_IOC_Jun26 {
    meta:
        description = "Detects GammaSteel campaign-specific IOC markers: orchestrator mutex, hardcoded registry key identifiers, C2 infrastructure, and masquerading User-Agent"
        author = "Thant Zin Win"
        date = "2026-06-10"
        reference = "https://blog.sekoia.io/fsbs-matryoshka-3-3-gamaredons-gifts-that-keeps-unpacking-gammasteel/"
        score = 100
        tags = "gamaredon, gammasteel, uac-0010, apt, russia, ukraine"
        mitre_attck = "T1059.001, T1112, T1547.001, T1041, T1036"

    strings:
        // Orchestrator mutex — unique to this GammaSteel build
        $x1 = "Global\\assembly307" ascii wide

        // Hardcoded orchestrator registry key name
        $x2 = "KeZdDboas5kpxbkgxxvBx" ascii wide

        // Hardcoded persistence/execution registry key name
        $x3 = "YxwHku2chu0bznt3kkyAB" ascii wide

        // Primary fallback C2 domain (hardcoded in stealer)
        $x4 = "justsstop.ru" ascii wide nocase

        // Hardcoded fallback C2 IP address
        $x5 = "165.22.170.129" ascii wide

        // Hardcoded iPhone User-Agent for fallback exfiltration masquerading
        $x6 = "iPhone; CPU iPhone OS 18_0 like Mac OS X" ascii wide

    condition:
        filesize < 5MB
        and 1 of ($x*)
}
