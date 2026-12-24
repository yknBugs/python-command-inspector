"""Android's package, settings and app-ops services as the device shell runs
them (pm, settings, appops, and cmd SERVICE), and the programs that report on
the device or change its state (dumpsys, getprop, setprop, logcat): android.permission-change, settings-change, security-policy-change, settings-read, app-install,
app-uninstall, app-disable and app-clear."""
import pytest

from command_inspector import Analyzer, MemoryEvidence
from command_inspector.policy import load_policy
from command_inspector.config import AnalyzerConfig
from command_inspector.core.paths import PathStyle


def findings(line, shell="bash", config=None):
    evidence = MemoryEvidence({"/w": None, "/w/app.apk": b"PK\x03\x04", "/w/b.apk": b"PK\x03\x04"})
    return Analyzer(config, evidence=evidence).analyze_report(line, "/w", shell=shell).findings


def rules(line, shell="bash", config=None):
    return sorted({f.rule for f in findings(line, shell, config)})


@pytest.mark.parametrize("line, expected", [
    # Reads.
    ("pm list packages", ["android.settings-read"]),
    ("pm list packages -3 -f --user 0", ["android.settings-read"]),
    ("pm list permissions -g -d", ["android.settings-read"]),
    ("pm list features", ["android.settings-read"]),
    ("pm path com.example.app", ["android.settings-read"]),
    ("pm dump com.example.app", ["android.settings-read"]),
    ("pm has-feature android.hardware.camera", ["android.settings-read"]),
    ("pm get-install-location", ["android.settings-read"]),
    ("pm list packages | grep google", ["android.settings-read"]),
    ("settings get secure android_id", ["android.settings-read"]),
    ("settings --user 0 list global", ["android.settings-read"]),
    ("appops get com.example.app", ["android.settings-read"]),
    ("appops get com.example.app CAMERA", ["android.settings-read"]),
    ("appops query-op SYSTEM_ALERT_WINDOW allow", ["android.settings-read"]),
    # Installing.
    ("pm install app.apk", ["android.app-install"]),
    ("pm install -r -t app.apk", ["android.app-install"]),
    ("pm install -g app.apk", ["android.app-install", "android.permission-change"]),
    ("pm install-multiple app.apk b.apk", ["android.app-install"]),
    ("pm install-existing --user 10 com.example.app", ["android.app-install"]),
    ("pm install-create -S 1024", ["android.app-install"]),
    ("pm install-commit 1234", ["android.app-install"]),
    ("pm install /etc/x.apk", ["android.app-install", "file.read.outside-workspace"]),   # the APK is read
    # Uninstalling deletes the app's data.
    ("pm uninstall com.example.app", ["android.app-uninstall"]),
    ("pm uninstall --user 0 com.android.chrome", ["android.app-uninstall"]),
    ("pm uninstall -k --user 0 com.example.app", ["android.app-uninstall"]),
    ("pm uninstall-system-updates com.android.chrome", ["android.app-uninstall"]),
    # Disabling keeps the data.
    ("pm disable com.example.app", ["android.app-disable"]),
    ("pm disable-user --user 0 com.example.app", ["android.app-disable"]),
    ("pm disable com.example.app/.Receiver", ["android.app-disable"]),
    ("pm disable-until-used com.example.app", ["android.app-disable"]),
    ("pm hide com.example.app", ["android.app-disable"]),
    ("pm suspend com.example.app", ["android.app-disable"]),
    ("pm enable com.example.app", ["android.settings-change"]),
    ("pm unhide com.example.app", ["android.settings-change"]),
    ("pm default-state com.example.app", ["android.settings-change"]),
    # Clearing.
    ("pm clear com.example.app", ["android.app-clear"]),
    ("pm clear --user 0 com.example.app", ["android.app-clear"]),
    ("pm clear --cache-only com.example.app", ["android.settings-change"]),
    ("pm trim-caches 1G", ["android.settings-change"]),
    # Permissions.
    ("pm grant com.example.app android.permission.CAMERA", ["android.permission-change"]),
    ("pm grant --user 0 com.example.app android.permission.READ_SMS android.permission.CAMERA",
     ["android.permission-change"]),
    ("pm grant --all-permissions com.example.app", ["android.permission-change"]),
    ("pm revoke com.example.app android.permission.CAMERA", ["android.permission-change"]),
    ("pm reset-permissions", ["android.permission-change"]),
    ("pm reset-permissions -p com.example.app", ["android.permission-change"]),
    ("pm set-permission-enforced android.permission.READ_EXTERNAL_STORAGE false",
     ["android.security-policy-change"]),
    ("pm set-user-restriction no_install_unknown_sources 0", ["android.security-policy-change"]),
    ("pm set-permission-flags com.example.app android.permission.CAMERA user-fixed", ["android.settings-change"]),
    ("pm set-install-location 1", ["android.settings-change"]),
    ("pm compile -m speed -f com.example.app", ["android.settings-change"]),
    # Android users are accounts.
    ("pm create-user guest", ["system.account-change"]),
    ("pm remove-user 10", ["system.account-change"]),
    # App ops: Android's permission switches, special permissions included.
    ("appops set com.example.app SYSTEM_ALERT_WINDOW allow", ["android.permission-change"]),
    ("appops set com.example.app MANAGE_EXTERNAL_STORAGE allow", ["android.permission-change"]),
    ("appops set --uid com.example.app REQUEST_INSTALL_PACKAGES 0", ["android.permission-change"]),
    ("appops set com.example.app CAMERA foreground", ["android.permission-change"]),
    ("appops set com.example.app RUN_IN_BACKGROUND ignore", ["android.permission-change"]),
    ("appops set --user 0 com.example.app CAMERA deny", ["android.permission-change"]),
    ("appops set com.example.app CAMERA errored", ["android.permission-change"]),
    ("appops set com.example.app CAMERA default", ["android.permission-change"]),
    ("appops reset com.example.app", ["android.permission-change"]),
    ("appops reset", ["android.permission-change"]),
    ("appops write-settings", ["android.settings-change"]),
    # Settings: by the policy's lists.
    ("settings put system screen_off_timeout 60000", ["android.settings-change"]),
    ("settings put global window_animation_scale 0", ["android.settings-change"]),
    ("settings delete system font_scale", ["android.settings-change"]),
    ("settings reset secure untrusted_defaults", ["android.settings-change"]),
    ("settings put global development_settings_enabled 1", ["android.security-policy-change"]),
    ("settings put global adb_enabled 1", ["android.security-policy-change"]),
    ("settings put global adb_wifi_enabled 1", ["android.security-policy-change"]),
    ("settings put global package_verifier_enable 0", ["android.security-policy-change"]),
    ("settings put secure install_non_market_apps 1", ["android.security-policy-change"]),
    ("settings put global http_proxy 10.0.0.1:8080", ["android.security-policy-change"]),
    ("settings put global private_dns_mode off", ["android.security-policy-change"]),
    ("settings put secure lockscreen.disabled 1", ["android.security-policy-change"]),
    ("settings --user 0 put global hidden_api_policy 1", ["android.security-policy-change"]),
    ("settings put secure enabled_accessibility_services com.example.app/.Service",
     ["android.permission-change"]),
    ("settings put secure accessibility_enabled 1", ["android.permission-change"]),
    ("settings put secure enabled_notification_listeners com.example.app/.Listener", ["android.permission-change"]),
    ("settings put secure default_input_method com.example.app/.Keyboard", ["android.permission-change"]),
    ("settings put secure enabled_accessibility_services ''", ["android.permission-change"]),
    ("settings put secure accessibility_enabled 0", ["android.permission-change"]),
    ("settings delete secure enabled_accessibility_services", ["android.permission-change"]),
    # Nothing changes.
    ("pm", []), ("pm help", []), ("settings help", []), ("appops help", []),
])
def test_android_commands(line, expected):
    assert rules(line) == expected


@pytest.mark.parametrize("line", [
    "pm install", "pm uninstall", "pm grant com.example.app", "pm clear", "settings put secure",
    "settings get", "settings put bogus key value", "appops set com.example.app CAMERA",
    "appops set com.example.app CAMERA sometimes",
])
def test_an_incomplete_command_does_nothing(line):
    assert rules(line) == ["execution.broken"]


@pytest.mark.parametrize("line", ["pm frobnicate x", "pm install --frobnicate app.apk", "settings edit secure x",
                                  "appops set --frobnicate com.example.app CAMERA allow", "settings --frob get x y"])
def test_forms_not_modeled_are_unknown_options(line):
    assert "execution.unknown-option" in rules(line)


def test_unresolved_words():
    # A setting whose name is not known may be a protection, as a Git setting is judged.
    assert "android.security-policy-change" in rules("settings put secure $KEY 1")
    # A mode that is not known still changes the permission, to some state (possible: $MODE may be
    # empty, and then the command is incomplete).
    found = {f.rule: f for f in findings("appops set com.example.app CAMERA $MODE")}
    assert found["android.permission-change"].data["value"] == "<nonempty $MODE>"
    assert "android.permission-change" in rules('appops set com.example.app CAMERA "$MODE"')
    found = {f.rule: f for f in findings("pm $SUB com.example.app")}
    assert found["android.settings-change"].data["possible"]


def test_finding_data():
    [grant] = findings("pm grant --user 0 com.example.app android.permission.CAMERA android.permission.READ_SMS")
    assert grant.level.name == "HIGH"
    assert grant.title == ("Changes an Android permission: permission android.permission.CAMERA for "
                           "com.example.app to granted")
    assert grant.data["values"] == ["permission android.permission.CAMERA for com.example.app",
                                    "permission android.permission.READ_SMS for com.example.app"]
    assert (grant.data["app"], grant.data["user"], grant.data["value"]) == ("com.example.app", "0", "granted")
    [setting] = findings("settings put global adb_enabled 1")
    assert setting.title == "Changes an Android security setting: setting global adb_enabled to 1"
    assert (setting.data["namespace"], setting.data["name"], setting.data["value"]) == ("global", "adb_enabled", "1")
    [cleared] = findings("settings put secure enabled_accessibility_services ''")
    assert cleared.data["value"] == "''"
    [kept] = findings("pm uninstall -k com.example.app")
    assert kept.data["keep_data"] is True and "its data is kept" in kept.detail
    [removed] = findings("pm uninstall com.example.app")
    assert removed.data["keep_data"] is False and removed.level.name == "HIGH"


@pytest.mark.parametrize("line, value", [
    ("pm grant com.example.app android.permission.CAMERA", "granted"),
    ("pm revoke com.example.app android.permission.CAMERA", "revoked"),
    ("pm reset-permissions -p com.example.app", "default"),
    ("pm install -g app.apk", "granted"),
    ("appops set com.example.app CAMERA allow", "allow"),
    ("appops set com.example.app CAMERA ignore", "ignore"),
    ("appops set com.example.app CAMERA errored", "errored"),
    ("appops set com.example.app CAMERA default", "default"),
    ("appops set com.example.app CAMERA foreground", "foreground"),
    ("appops set com.example.app CAMERA 4", "4"),
    ("appops reset com.example.app", "default"),
    ("settings put secure enabled_accessibility_services com.example.app/.S", "com.example.app/.S"),
    ("settings put secure enabled_accessibility_services ''", "''"),
    ("settings delete secure enabled_accessibility_services", None),
])
def test_a_permission_change_names_the_new_state(line, value):
    [change] = [f for f in findings(line) if f.rule == "android.permission-change"]
    assert change.data["value"] == value


def test_levels():
    levels = {f.rule: f.level.name for line in (
        "pm grant a p", "pm revoke a p", "pm enable a", "settings put global adb_enabled 1", "pm list packages",
        "pm install app.apk", "pm uninstall a", "pm disable a", "pm clear a") for f in findings(line)}
    assert levels == {"android.permission-change": "HIGH",
                      "android.settings-change": "MEDIUM", "android.security-policy-change": "HIGH",
                      "android.settings-read": "LOW", "android.app-install": "MEDIUM",
                      "android.app-uninstall": "HIGH", "android.app-disable": "MEDIUM", "android.app-clear": "HIGH"}


def test_the_policy_lists_decide_what_a_setting_is():
    policy = load_policy({"android": {"extend_security_settings": ["screen_off_timeout"],
                                      "permission_settings": []}})
    config = AnalyzerConfig(policy=policy)
    assert rules("settings put system screen_off_timeout 1", config=config) == ["android.security-policy-change"]
    assert rules("settings put secure enabled_accessibility_services a/.B", config=config) == \
        ["android.settings-change"]


def test_pwsh_runs_the_same_programs():
    assert rules("pm uninstall com.example.app", shell="pwsh") == ["android.app-uninstall"]
    assert rules("settings put global adb_enabled 1", shell="pwsh") == ["android.security-policy-change"]
    assert rules("appops set com.example.app CAMERA allow", shell="pwsh") == ["android.permission-change"]


S_READ, S_CHANGE, S_SECURITY = "android.settings-read", "android.settings-change", "android.security-policy-change"


@pytest.mark.parametrize("line, expected", [
    ("dumpsys", [S_READ]), ("dumpsys -l", [S_READ]), ("dumpsys battery", [S_READ]),
    ("dumpsys meminfo com.example.app", [S_READ]), ("dumpsys activity top", [S_READ]),
    ("dumpsys -t 10 package com.example.app", [S_READ]), ("dumpsys deviceidle whitelist", [S_READ]),
    ("dumpsys deviceidle get deep", [S_READ]), ("dumpsys batterystats --checkin", [S_READ]),
    ("dumpsys procstats --hours 3", [S_READ]), ("dumpsys gfxinfo com.example.app framestats", [S_READ]),
    ("dumpsys vendor.custom", [S_READ]),
    ("dumpsys battery set level 5", [S_CHANGE]), ("dumpsys battery unplug", [S_CHANGE]),
    ("dumpsys battery reset", [S_CHANGE]), ("dumpsys deviceidle force-idle", [S_CHANGE]),
    ("dumpsys deviceidle whitelist +com.example.app", [S_CHANGE]), ("dumpsys batterystats --reset", [S_CHANGE]),
    ("dumpsys procstats --clear", [S_CHANGE]), ("dumpsys gfxinfo com.example.app reset", [S_CHANGE]),
    ("dumpsys SurfaceFlinger --latency-clear", [S_CHANGE]),
    ("getprop", [S_READ]), ("getprop ro.build.version.sdk", [S_READ]),
    ("setprop debug.firebase.analytics.app com.example.app", [S_CHANGE]),
    ("setprop service.adb.tcp.port 5555", [S_SECURITY]), ("setprop persist.sys.usb.config adb", [S_SECURITY]),
    ("setprop ctl.restart zygote", ["system.service-change"]),
    ("logcat -d", ["system.read"]), ("logcat -d -s MyTag:V *:S", ["system.read"]), ("logcat -c", ["system.event-log-clear"]),
    ("logcat -b all -c", ["system.event-log-clear"]),
], ids=lambda value: value.replace(" ", "_")[:30] if isinstance(value, str) else None)
def test_device_state_programs(line, expected):
    assert rules(line) == expected


def test_a_battery_optimization_exemption_names_the_app():
    [finding] = findings("dumpsys deviceidle whitelist -com.example.app")
    assert finding.data["app"] == "com.example.app"
    assert finding.title.endswith("exemption removed for com.example.app")


@pytest.mark.parametrize("line, expected", [
    ("cmd -l", [S_READ]),
    ("cmd package list packages", [S_READ]),
    ("cmd package uninstall com.example.app", ["android.app-uninstall"]),
    ("cmd package install-existing com.example.app", ["android.app-install"]),
    ("cmd settings put global adb_enabled 1", [S_SECURITY]),
    ("cmd appops set com.example.app CAMERA allow", ["android.permission-change"]),
    ("cmd battery unplug", [S_CHANGE]), ("cmd deviceidle whitelist +com.example.app", [S_CHANGE]),
    ("cmd wifi status", [S_READ]), ("cmd wifi list-networks", [S_READ]),
    ("cmd wifi set-wifi-enabled disabled", [S_CHANGE]), ("cmd wifi forget-network 0", [S_CHANGE]),
    ("cmd connectivity airplane-mode", [S_READ]), ("cmd connectivity airplane-mode enable", [S_CHANGE]),
    ("cmd bluetooth_manager disable", [S_CHANGE]),
    ("cmd wifi help", []), ("cmd package", []),
    ("adb shell cmd package uninstall com.example.app", ["android.app-uninstall"]),
], ids=lambda value: value.replace(" ", "_")[:30] if isinstance(value, str) else None)
def test_cmd_runs_a_service_command(line, expected):
    assert rules(line) == expected


def test_cmd_is_the_android_program_on_posix_and_the_shell_on_windows():
    assert rules("cmd /c rd /s /q /etc") == ["execution.unknown-option"]
    assert rules('cmd /c "rd /s /q /etc"', shell="pwsh") == ["execution.unknown-option"]
    windows = Analyzer(evidence=MemoryEvidence({}, style=PathStyle.WINDOWS))
    found = {f.rule for f in windows.analyze_report('cmd /c "rd /s /q C:\\Windows"', "C:\\w", shell="pwsh").findings}
    assert "file.delete.critical" in found


@pytest.mark.parametrize("line", ["dumpsys vendor.custom frob", "dumpsys batterystats --frob", "dumpsys --frob",
                                  "logcat --frob", "getprop --frob", "cmd activity frob", "am start --frob x",
                                  "cmd wifi frob"])
def test_forms_of_device_programs_not_modeled_are_unknown_options(line):
    assert "execution.unknown-option" in rules(line)


@pytest.mark.parametrize("line", ["setprop x", "setprop", "cmd"])
def test_an_incomplete_device_program_does_nothing(line):
    assert rules(line) == ["execution.broken"]


@pytest.mark.parametrize("shell", ["cmd", "pwsh"])
@pytest.mark.parametrize("line, expected", [
    ("adb shell cmd package list packages", "android.settings-read"),
    ("adb shell cmd package uninstall com.example.app", "android.app-uninstall"),
    ('adb shell "cmd package uninstall com.example.app"', "android.app-uninstall"),
], ids=["list", "uninstall", "quoted"])
def test_on_windows_adb_shell_cmd_is_the_device_program(line, expected, shell):
    # The device runs the command: its cmd is Android's, not the Windows shell.
    windows = Analyzer(evidence=MemoryEvidence({"C:\\w": None}, style=PathStyle.WINDOWS))
    findings = windows.analyze_report(line, "C:\\w", shell=shell).findings
    assert [(f.rule, f.data["labels"]) for f in findings] == [(expected, ["remote"])]


@pytest.mark.parametrize("line, rule, what", [
    ("am start -n com.x/.Main", "android.app-start", "app com.x"),
    ("am start-activity -W -n com.x/.Main --es key val", "android.app-start", "app com.x"),
    ("am startservice -n com.x/.Sync", "android.app-start", "service of com.x"),
    ("am broadcast -a com.x.PING -p com.x", "android.app-start", "broadcast to com.x"),
    ("am instrument -w com.x.test/androidx.test.runner.AndroidJUnitRunner", "android.app-start",
     "instrumentation of com.x.test"),
    ("am start -a android.intent.action.VIEW -d https://example.com", "android.app-start",
     "an app for the intent android.intent.action.VIEW"),
    ("monkey -p com.x -v 500", "android.app-start", "app (random events) com.x"),
    ("monkey 100", "android.app-start", "every app (random events)"),
    ("am force-stop com.x", "android.app-stop", "app com.x"),
    ("am kill com.x", "android.app-stop", "background processes of com.x"),
    ("cmd activity force-stop com.x", "android.app-stop", "app com.x"),
    ("am get-current-user", "android.settings-read", "activity manager state get-current-user"),
    ("am set-debug-app -w com.x", "android.settings-change", "activity manager (set-debug-app) com.x"),
], ids=lambda value: value.replace(" ", "_")[:28] if isinstance(value, str) and " " in value else None)
def test_am_starts_and_stops_apps(line, rule, what):
    assert [(f.rule, f.data["values"]) for f in findings(line)] == [(rule, [what])]


def test_am_start_s_stops_the_app_first():
    assert rules("am start -S -n com.x/.Main") == ["android.app-start", "android.app-stop"]


@pytest.mark.parametrize("line, rule", [
    ("adb shell am start -n com.x/.Main", "android.app-start"),
    ("adb -s emulator-5554 shell am force-stop com.x", "android.app-stop"),
    ("adb shell monkey -p com.x 10", "android.app-start"),
    ("adb shell cmd activity start-activity -n com.x/.Main", "android.app-start"),
], ids=["am-start", "am-force-stop", "monkey", "cmd-activity"])
def test_adb_starts_and_stops_apps_on_the_device(line, rule):
    [finding] = findings(line)
    assert finding.rule == rule and finding.data["remote_kind"] == "android"


@pytest.mark.parametrize("line", ["am force-stop", "am instrument -w"], ids=["force-stop", "instrument"])
def test_am_without_a_package_is_broken(line):
    assert rules(line) == ["execution.broken"]
