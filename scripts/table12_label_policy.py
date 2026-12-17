"""Conservative, inspectable single-pair annotation proposals for Table 12.

The generated manifest is reviewed before benchmark export. No model prediction
is read here; unknown cases stay unlabeled rather than becoming benign.
"""

import base64
from collections import Counter
import ntpath
import re
from build_benchmarks_table12 import (
    REPORT,
    ANNOTATIONS,
    TARGETS,
    load_csv,
    save_json,
    candidate_hash,
)


def decoded(command):
    result = []
    for match in re.finditer(
        r'(?i)(?<!\w)-(?:enc(?:odedcommand)?|e)\s+["\x27]?([a-zA-Z0-9+/]{20,}={0,2})',
        command,
    ):
        try:
            result.append(base64.b64decode(match.group(1) + "===").decode("utf-16-le"))
        except (ValueError, UnicodeError):
            pass
    return "\n".join(result)


OS_PAIRS = {
    "smss.exe": {"smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "autochk.exe"},
    "wininit.exe": {"services.exe", "lsass.exe", "lsm.exe"},
    "winlogon.exe": {
        "logonui.exe",
        "userinit.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "atbroker.exe",
    },
    "services.exe": {
        "svchost.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "msmpeng.exe",
        "mpcmdrun.exe",
        "taskhost.exe",
        "taskhostw.exe",
        "wermgr.exe",
        "sppsvc.exe",
        "lsm.exe",
        "dllhost.exe",
        "trustedinstaller.exe",
    },
    "svchost.exe": {
        "dllhost.exe",
        "wmiprvse.exe",
        "wudfhost.exe",
        "wermgr.exe",
        "installagent.exe",
        "backgroundtaskhost.exe",
        "sihost.exe",
        "taskhost.exe",
        "taskhostw.exe",
        "audiodg.exe",
        "searchindexer.exe",
        "mpcmdrun.exe",
        "wuauclt.exe",
        "usoclient.exe",
        "tiworker.exe",
        "trustedinstaller.exe",
        "dismhost.exe",
        "sppsvc.exe",
        "w3wp.exe",
        "svchost.exe",
        "systemsettings.exe",
        "shellexperiencehost.exe",
        "dstokenclean.exe",
        "aitagent.exe",
        "skypehost.exe",
        "mobsync.exe",
        "lockapphost.exe",
    },
    "searchindexer.exe": {"searchprotocolhost.exe", "searchfilterhost.exe"},
    "ngentask.exe": {"ngen.exe"},
    "ngen.exe": {"mscorsvw.exe"},
    "taskhostw.exe": {"ngentask.exe"},
    "trustedinstaller.exe": {"tiworker.exe"},
    "userinit.exe": {"explorer.exe"},
    "msmpeng.exe": {"mpcmdrun.exe"},
}
OS_PAIRS["services.exe"].update(
    {
        "msdtc.exe",
        "msiexec.exe",
        "ismserv.exe",
        "sysmon64.exe",
        "dfssvc.exe",
        "dns.exe",
        "dfsrs.exe",
        "vds.exe",
        "microsoft.activedirectory.webservices.exe",
    }
)
OS_PAIRS["svchost.exe"].update(
    {
        "vdsldr.exe",
        "systemsettingsbroker.exe",
        "unsecapp.exe",
        "tstheme.exe",
        "dmclient.exe",
        "openwith.exe",
        "rdpclip.exe",
    }
)


def decide(row):
    parent = ntpath.basename(row["ParentImage"]).lower()
    child = ntpath.basename(row["Image"]).lower()
    command = row["CommandLine"].lower()
    pc = row["ParentCommandLine"].lower()
    both = command + "\n" + pc
    de, pe = decoded(row["CommandLine"]), decoded(row["ParentCommandLine"])

    def result(label, reason, evidence, category=None, priority=100):
        locator = f"source={row['SourceFile']}; host={row['Computer']}; GUID={row['ProcessGuid']}; record={row['SourceRecord']}"
        return {
            "label": label,
            "reason": reason,
            "evidence": evidence + " | Definition 2.1.1 / Section 7.4; " + locator,
            "category": category
            or (
                "obvious_attack"
                if label == -1
                else "obvious_benign" if label == 1 else "ambiguous"
            ),
            "priority": priority,
        }

    if row["MicrosoftFilterBasis"] == "excluded":
        return result(
            None,
            "identity_unresolved_or_non_microsoft",
            "Neither side passes the unchanged Microsoft identity policy.",
            "identity",
        )
    if any(
        s in command or s in de.lower()
        for s in ["install-atomicredteam.ps1", "install-atomicsfolder.ps1"]
    ):
        return result(
            None,
            "ambiguous_lab_setup_download",
            "Installs the testing framework, not an attack execution; encoded remote administrative bootstrap is not used as a positive.",
            "ambiguous_administration",
        )
    # Explicit user exclusions precede parent indicators, including encoded PS.
    if child in {
        "whoami.exe",
        "hostname.exe",
        "tasklist.exe",
        "netstat.exe",
        "net.exe",
        "net1.exe",
        "findstr.exe",
        "find.exe",
        "help.exe",
    }:
        return result(
            None,
            "ambiguous_administration_discovery",
            "Short discovery/account/file-search operation also occurs during ordinary administration; not relabeled benign.",
            "ambiguous_administration",
        )
    if (
        child == "vssadmin.exe"
        and "delete shadows" in command
        or child == "wmic.exe"
        and "shadowcopy delete" in command
    ):
        return result(
            None,
            "ambiguous_shadowcopy_administration",
            "Excluded under the requested conservative policy despite surrounding attack context.",
            "ambiguous_administration",
        )
    if child == "certutil.exe" and any(
        s in command for s in ["-dcinfo", "-store", "-backupdb"]
    ):
        return result(
            None,
            "ambiguous_certutil_administration",
            "Certificate inspection/backup command alone does not establish malicious intent.",
            "ambiguous_administration",
        )
    if child == "cmd.exe" and (
        parent in {"psexesvc.exe", "psexec.exe"}
        or re.search(r'/c\s+"?(dir\b|echo\b|exit\b|ls\b|ifconfig\b)', command)
    ):
        return result(
            None,
            "ambiguous_shell_administration",
            "Plain shell or short filesystem/discovery command without an explicit payload in the child.",
            "ambiguous_administration",
        )
    if "gsi=%appdata%\\%random%.vbs" in both:
        return result(
            -1,
            "obfuscated_vbs_dropper",
            "Word/cmd constructs randomized AppData VBScript with character/string obfuscation. Official BOTSv1 Q204/208 corroborates this script.",
            priority=0,
        )
    if child == "bcdedit.exe" and any(
        s in command
        for s in ["recoveryenabled no", "bootstatuspolicy ignoreallfailures"]
    ):
        return result(
            -1,
            "disable_boot_recovery",
            "Explicit disabling of boot recovery/failure policy from suspicious executable parent.",
            priority=5,
        )
    if child == "wevtutil.exe" and re.search(r"\scl\s", command):
        return result(
            -1,
            "clear_windows_event_log",
            "Explicitly clears the named Windows event log in the observed attack pair.",
            priority=30,
        )
    if child == "netsh.exe" and "advfirewall" in command and "state off" in command:
        return result(
            -1,
            "disable_windows_firewall",
            "Disables firewall profiles; this is not a show/query operation.",
            priority=5,
        )
    if child in {"powershell.exe", "pwsh.exe"}:
        if de and any(
            s in de.lower() for s in ["ansible", "exec_wrapper", "module_wrapper"]
        ):
            return result(
                None,
                "ambiguous_encoded_management_wrapper",
                "Decoded content is a deployment/Ansible wrapper; encoding and ScriptBlock.Create alone do not prove an attack.",
                "ambiguous_administration",
            )
        if de and any(
            s in de.lower()
            for s in [
                "amsi",
                "downloadstring",
                "downloadfile",
                "iex",
                "invoke-expression",
                "invoke-shellcode",
                "virtualalloc",
            ]
        ):
            return result(
                -1,
                "encoded_powershell_payload",
                "Actual EncodedCommand decodes to staged execution/bypass: "
                + de[:220].replace("\n", " "),
                priority=1,
            )
        if any(
            s in command
            for s in [
                "invoke-mimikatz",
                "invoke-shellcode",
                "amsiinitfailed",
                "sekurlsa",
                "lsadump::",
            ]
        ):
            return result(
                -1,
                "powershell_explicit_attack_payload",
                "Credential extraction, shellcode or AMSI bypass explicitly named in the executed command.",
                priority=2,
            )
        if ("iex" in command or "invoke-expression" in command) and any(
            s in command
            for s in [
                "downloadstring",
                "downloadfile",
                "frombase64string",
                "getstring",
                "system.net.webclient",
                ".responsetext",
            ]
        ):
            return result(
                -1,
                "powershell_staged_execution",
                "Downloads/decodes script data and executes it through IEX within this pair.",
                priority=1,
            )
        if "-enc $x" in command and any(
            s in command for s in ["hkcu:software", "hklm:"]
        ):
            return result(
                -1,
                "registry_stored_encoded_payload",
                "Reads registry data and runs it as an encoded PowerShell command.",
                priority=2,
            )
        if "set-mppreference" in command and re.search(
            r"-disable\w+\s+(?:\$true|1)", command
        ):
            return result(
                -1,
                "disable_defender_protection",
                "Explicitly turns off a Windows Defender protection setting.",
                priority=3,
            )
        if "-stream" in command and (
            "invoke-expression" in command or "iex" in command
        ):
            return result(
                -1,
                "powershell_ads_execution",
                "Reads executable script data from an NTFS alternate stream and invokes it.",
                priority=4,
            )
    if child == "cmd.exe" and any(
        s in command
        for s in [
            "mshta.exe javascript:",
            "mshta vbscript:",
            "invoke-mimikatz",
            "invoke-apppathbypass",
        ]
    ):
        return result(
            -1,
            "shell_explicit_payload_chain",
            "Child command visibly launches scriptlet/credential/UAC-bypass payload; not a plain administrative shell.",
            priority=4,
        )
    if (
        child == "cmd.exe"
        and ("iex" in command or "invoke-expression" in command)
        and any(
            s in command
            for s in [
                "downloadstring",
                "downloadfile",
                ".responsetext",
                "frombase64string",
            ]
        )
    ):
        return result(
            -1,
            "shell_staged_payload_chain",
            "Command interpreter explicitly launches downloaded/decoded PowerShell payload.",
            priority=4,
        )
    if (
        child in {"reg.exe", "cmd.exe", "powershell.exe"}
        and "windows defender" in command
        and "disable" in command
        and "disableenhancednotifications" not in command
        and re.search(r'(?:/d\s+"?1\b|value\s+1)', command)
    ):
        return result(
            -1,
            "disable_defender_registry",
            "Sets Defender disable-protection policy value to one.",
            priority=4,
        )
    if child in {"cmd.exe", "powershell.exe", "procdump.exe", "procdump64.exe"} and (
        "sekurlsa::" in command or "lsass" in command and re.search(r"\s-ma\s", command)
    ):
        return result(
            -1,
            "explicit_lsass_credential_dump",
            "Command explicitly dumps LSASS memory or extracts logon passwords with sekurlsa.",
            priority=3,
        )
    if child == "mshta.exe" and any(
        s in command
        for s in ["javascript:", "vbscript:", "http://", "https://", "about:"]
    ):
        return result(
            -1,
            "mshta_script_proxy",
            "Proxies inline/remote script execution using the HTML application host.",
            priority=3,
        )
    if child == "regsvr32.exe" and ("scrobj.dll" in command or "/i:http" in command):
        return result(
            -1,
            "regsvr32_scriptlet_proxy",
            "Uses scrobj/remote scriptlet arguments for proxied script execution.",
            priority=3,
        )
    if child == "rundll32.exe" and any(
        s in command
        for s in [
            "javascript:",
            "vbscript:",
            "runhtmlapplication",
            "minidump",
            "http://",
            "https://",
            "\\atomicredteam\\",
            "\\appdata\\",
            "\\temp\\",
            "\\payloads\\beacon.dll",
        ]
    ):
        return result(
            -1,
            "rundll32_payload_proxy",
            "Executes script, dumps process memory or loads explicit non-system test payload from a user/temporary path.",
            priority=3,
        )
    if child in {"installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe"} and any(
        s in command
        for s in [
            "\\atomicredteam\\",
            "\\atomic-red-team\\",
            "\\temp\\",
            "\\appdata\\",
            "\\desktop\\",
            "\\downloads\\netconn.dll",
            "\\downloads\\regsvcs.dll",
        ]
    ):
        return result(
            -1,
            "trusted_utility_user_payload",
            "Developer/registration utility executes a user-path test payload in the official technique capture.",
            priority=4,
        )
    if child == "installutil.exe" and any(
        s in command for s in ["peloader", "revshell.exe", ".\\temp.exe"]
    ):
        return result(
            -1,
            "installutil_test_payload",
            "InstallUtil uninstall/help entry point invokes explicit PE loader/reverse-shell test payload with logging disabled.",
            priority=4,
        )
    if (
        child == "mshta.exe"
        and any(s in command for s in ["\\test.hta", "t1218.005.hta"])
        and any(
            s in both for s in ["atomictestharnesses", "invoke-webrequest", "test.hta"]
        )
    ):
        return result(
            -1,
            "mshta_local_test_payload",
            "HTA proxy executes a local/UNC test script in the official T1218.005 capture.",
            priority=4,
        )
    if child == "regsvr32.exe" and any(
        s in command for s in ["allthethings", "shell32.jpg"]
    ):
        return result(
            -1,
            "regsvr32_disguised_payload",
            "Registers explicit test DLL or executable content disguised with a .jpg extension.",
            priority=4,
        )
    if child == "wmic.exe" and (
        "/format:" in command
        and (".xsl" in command or "http" in command)
        or "process call create" in command
        and any(s in command for s in ["powershell", "\\temp\\", "\\appdata\\"])
    ):
        return result(
            -1,
            "wmic_payload_execution",
            "Remote XSL or explicit staged payload passed to WMIC, rather than a generic query.",
            priority=4,
        )
    if (
        child == "bitsadmin.exe"
        and ("/transfer" in command or "/setnotifycmdline" in command)
        and any(
            s in command
            for s in ["http://", "https://", ":ads", "powershell", "cmd.exe"]
        )
    ):
        args = re.sub(r'^.*?bitsadmin(?:\.exe)?"?\s+', "", command, count=1)
        if "/transfer" in command and not any(
            s in args for s in [".ps1", ".exe", ".dll", ":ads"]
        ):
            return result(
                None,
                "ambiguous_bits_file_transfer",
                "Ordinary BITS file transfer/upload of a document/license is not an obvious malicious single pair.",
                "ambiguous_administration",
            )
        return result(
            -1,
            "bits_job_payload",
            "BITS job transfers a remote payload or attaches a command notification.",
            priority=4,
        )
    if (
        child == "certutil.exe"
        and any(s in command for s in ["-urlcache", "-verifyctl"])
        and ("http://" in command or "https://" in command)
    ):
        return result(
            -1,
            "certutil_payload_download",
            "Certificate utility retrieves a remote payload via URL cache/verify interface.",
            priority=4,
        )
    if (
        child == "reg.exe"
        and " add " in command
        and any(
            s in command for s in ["\\ms-settings\\", "\\mscfile\\", "delegateexecute"]
        )
    ):
        return result(
            -1,
            "registry_uac_bypass",
            "Changes per-user shell handler or DelegateExecute for UAC bypass.",
            priority=2,
        )
    if (
        child == "schtasks.exe"
        and "/create" in command
        and "/tr" in command
        and any(
            s in command
            for s in [" -enc ", "iex", "frombase64string", "\\temp\\", "\\appdata\\"]
        )
    ):
        return result(
            -1,
            "scheduled_payload_execution",
            "Task action embeds staged/encoded or temporary payload.",
            priority=4,
        )
    if (
        child == "csc.exe"
        and ".cmdline" in command
        and any(s in command for s in ["\\temp\\", "\\appdata\\"])
    ):
        offensive = [
            "virtualalloc",
            "createremotethread",
            "amsiutils",
            "invoke-shellcode",
            "shellcode",
            "reverseshell",
            "sekurlsa",
        ]
        if any(s in pc or s in pe.lower() for s in offensive):
            return result(
                -1,
                "dynamic_payload_compilation",
                "Temporary .cmdline compilation has direct-parent code showing memory-injection/bypass payload.",
                priority=12,
            )
        return result(
            None,
            "ambiguous_temporary_compilation",
            "Temporary .cmdline files also occur in sdiagnhost, Ansible and ordinary Add-Type; no visible malicious source code in this pair.",
            "ambiguous_administration",
        )
    if child == "cvtres.exe" and parent == "csc.exe":
        return result(
            None,
            "ambiguous_resource_compilation",
            "Direct pair only exposes ordinary compiler/resource arguments; source payload intent is unavailable.",
            "ambiguous_administration",
        )
    if (
        pe
        and not any(
            s in pe.lower() for s in ["ansible", "exec_wrapper", "module_wrapper"]
        )
        and any(
            s in pe.lower()
            for s in ["amsi", "iex", "downloadstring", "invoke-expression"]
        )
        and child not in {"conhost.exe", "schtasks.exe"}
    ):
        if any(
            s in command for s in ["\\temp\\", "\\appdata\\", "http://", "https://"]
        ) or child in {"fodhelper.exe", "eventvwr.exe"}:
            return result(
                -1,
                "encoded_parent_payload_execution",
                "Direct parent decodes staged/bypass payload; child is its user-path/remote payload or auto-elevating proxy. No multi-hop inference.",
                priority=7,
            )
    if "botsv1" in row["DatasetId"] and any(
        s in command
        for s in ["121214.tmp", "\\qqjxzrbkck72xzrgs\\adaptertroubleshooter.exe"]
    ):
        if child == "cmd.exe" or parent in {"cmd.exe", "wscript.exe", "explorer.exe"}:
            return result(
                -1,
                "cerber_user_path_payload",
                "Visible AppData .tmp payload execution/self-removal or oddly nested executable. Official BOTSv1 Q208 corroborates delivery.",
                priority=6,
            )
    if (
        "botsv1" in row["DatasetId"]
        and child == "wscript.exe"
        and "# decrypt my files #" in command
    ):
        return result(
            -1,
            "cerber_ransom_script",
            "WScript executes the explicitly named ransomware-note VBScript from the user Desktop, directly launched by user-path osk.exe; official Q202/204 supports Cerber context.",
            priority=6,
        )
    if (
        "botsv1" in row["DatasetId"]
        and child == "taskkill.exe"
        and "osk.exe" in command
        and "\\appdata\\roaming\\" in pc
        and "& del " in pc
    ):
        return result(
            -1,
            "cerber_self_removal_chain",
            "Direct parent command both kills and deletes the user-path ransomware executable; the full chain is visible within this pair.",
            priority=6,
        )
    if (
        parent in OS_PAIRS
        and child in OS_PAIRS[parent]
        and not any(
            s in both
            for s in [
                "atomicredteam",
                "atomic-red-team",
                "121214.tmp",
                " -enc ",
                "invoke-atomic",
                "iex(",
            ]
        )
    ):
        if child != "ngen.exe" or any(
            s in command
            for s in [
                "system.",
                "microsoft.",
                "executequeueditems",
                "removetaskdelaystarttrigger",
            ]
        ):
            return result(
                1,
                "normal_windows_component_chain",
                f"Expected OS/service/.NET maintenance pair {parent} -> {child}, standard switches/assembly/pipes; no payload URL or user script.",
                priority=0 if child not in {"ngen.exe", "mscorsvw.exe"} else 10,
            )
    if (
        parent == "svchost.exe"
        and child == "rundll32.exe"
        and any(
            s in command
            for s in [
                "dfdts.dll,dfdgetdefaultpolicyandsmart",
                "appxdeploymentextensions.dll,shellrefresh",
                "hotplug.dll,hotplugejectvetoed",
                "windows.storage.applicationdata.dll,cleanuptemporarystate",
                "startupscan.dll,susruntask",
            ]
        )
    ):
        return result(
            1,
            "normal_windows_dll_maintenance",
            "Known service maintenance DLL entry point; no arbitrary DLL or URL.",
            priority=3,
        )
    if (
        child == "conhost.exe"
        and parent
        in {
            "csrss.exe",
            "mpcmdrun.exe",
            "ngen.exe",
            "winsat.exe",
            "defrag.exe",
            "srtasks.exe",
            "dmclient.exe",
        }
        and not any(s in pc for s in ["atomic", " -enc ", "iex"])
    ):
        return result(
            1,
            "normal_console_host",
            "Console initialization for standard OS maintenance process; no attack script in direct parent.",
            priority=5,
        )
    if (
        child == "cscript.exe"
        and parent == "ccsvchst.exe"
        and "\\symantec\\symantec endpoint protection\\" in command
        and "//job:agenthiscript" in command
        and "\\symantec\\" in row["ParentImage"].lower()
    ):
        return result(
            1,
            "normal_symantec_health_script",
            "Symantec service invokes installed AgentHIScript under Program Files, not an unknown temporary script.",
            priority=20,
        )
    if (
        parent in {"splunkd.exe", "splunk.exe"}
        and child == "cmd.exe"
        and "\\splunkuniversalforwarder\\" in both
        and any(
            s in command
            for s in [
                "_internal",
                "--scheme",
                "--no-log",
                "btool server list",
                "btool web list",
            ]
        )
    ):
        return result(
            1,
            "normal_splunk_forwarder_via_cmd",
            "Installed forwarder internal configuration command with Microsoft cmd on one side.",
            priority=8,
        )
    return result(
        None,
        "insufficient_single_pair_evidence",
        "No reviewed decisive attack indicator or explicit normal component-chain rule; remains unknown.",
        "unresolved",
    )


def main():
    samples, counts = {}, {}
    for dataset in TARGETS:
        rows = load_csv(REPORT / (dataset + "_candidates.csv.gz"))
        counter = Counter()
        variant_labels = {}
        for variant in load_csv(REPORT / (dataset + "_variants.csv.gz")):
            variant_labels.setdefault(variant["SampleId"], set()).add(
                decide(variant)["label"]
            )
        for row in rows:
            decision = decide(row)
            if decision["label"] is not None and variant_labels.get(
                row["SampleId"], {decision["label"]}
            ) != {decision["label"]}:
                decision = dict(
                    decision,
                    label=None,
                    reason="ambiguous_parent_command_variants",
                    category="ambiguous",
                    evidence="Same deduplication key has parent-command variants with different single-pair conclusions; no favorable variant is cherry-picked. "
                    + decision["evidence"],
                )
            samples[row["SampleId"]] = decision
            counter[(str(decision["label"]), decision["reason"])] += 1
        counts[dataset] = {str(k): v for k, v in counter.items()}
        print(dataset, Counter(samples[r["SampleId"]]["label"] for r in rows))
    save_json(
        ANNOTATIONS,
        {
            "policy_revision": "table12-obvious-v2",
            "scope": "controlled_single_pair_rules; review selected subset before export; no model scores",
            "candidate_files": {
                n: candidate_hash(REPORT / (n + "_candidates.csv.gz")) for n in TARGETS
            },
            "samples": samples,
        },
    )
    save_json(REPORT / "annotation_summary.json", counts)


if __name__ == "__main__":
    main()
