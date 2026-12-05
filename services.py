"""What each TCC service protects, in plain words, and what the numbers mean."""

from typing import Any, Dict, Tuple

TIERS = ("high", "medium", "low", "internal")

# raw name -> (what System Settings calls it, risk tier)
# high:     control of the Mac or of everything on it
# medium:   your personal data or devices
# low:      minor or narrow
# internal: Apple plumbing that System Settings never shows
SERVICES: Dict[str, Tuple[str, str]] = {
    "kTCCServiceSystemPolicyAllFiles": ("Full Disk Access", "high"),
    "kTCCServiceAccessibility": ("Accessibility (control the computer)", "high"),
    "kTCCServiceScreenCapture": ("Screen Recording", "high"),
    "kTCCServiceListenEvent": ("Input Monitoring (read keystrokes)", "high"),
    "kTCCServicePostEvent": ("Send keystrokes and clicks", "high"),
    "kTCCServiceAppleEvents": ("Automation (control another app)", "high"),
    "kTCCServiceSystemPolicyAppBundles": ("App Management (modify other apps)", "high"),
    "kTCCServiceEndpointSecurityClient": ("Endpoint Security (monitor every process)", "high"),
    "kTCCServiceDeveloperTool": ("Developer Tools (skip Gatekeeper checks)", "high"),
    "kTCCServiceCamera": ("Camera", "medium"),
    "kTCCServiceMicrophone": ("Microphone", "medium"),
    "kTCCServiceSystemPolicyDesktopFolder": ("Desktop folder", "medium"),
    "kTCCServiceSystemPolicyDocumentsFolder": ("Documents folder", "medium"),
    "kTCCServiceSystemPolicyDownloadsFolder": ("Downloads folder", "medium"),
    "kTCCServiceSystemPolicyNetworkVolumes": ("Network volumes", "medium"),
    "kTCCServiceSystemPolicyRemovableVolumes": ("Removable volumes", "medium"),
    "kTCCServiceSystemPolicySysAdminFiles": ("Administer the computer's files", "medium"),
    "kTCCServiceSystemPolicyAppData": ("Data from other apps", "medium"),
    "kTCCServiceAddressBook": ("Contacts", "medium"),
    "kTCCServiceCalendar": ("Calendars", "medium"),
    "kTCCServiceReminders": ("Reminders", "medium"),
    "kTCCServicePhotos": ("Photos", "medium"),
    "kTCCServicePhotosAdd": ("Add to Photos", "low"),
    "kTCCServiceMediaLibrary": ("Media & Apple Music", "low"),
    "kTCCServiceSpeechRecognition": ("Speech Recognition", "low"),
    "kTCCServiceBluetoothAlways": ("Bluetooth", "low"),
    "kTCCServiceFocusStatus": ("Focus status", "low"),
    "kTCCServiceUserTracking": ("Tracking across apps", "low"),
    "kTCCServiceFileProviderDomain": ("Files from a file provider", "low"),
    "kTCCServiceFileProviderPresence": ("See when file provider files are in use", "low"),
    "kTCCServiceWebBrowserPublicKeyCredential": ("Passkeys in a web browser", "low"),
    "kTCCServiceLiverpool": ("iCloud/CloudKit sync (internal)", "internal"),
    "kTCCServiceUbiquity": ("iCloud Drive documents (internal)", "internal"),
}

# Terminal apps (and VS Code, whose built-in terminal counts): everything run in
# them inherits their grants (Lesson 2), and Automation can type into them
# (Lesson 4).
TERMINALS = frozenset([
    "com.apple.Terminal", "com.googlecode.iterm2", "dev.warp.Warp-Stable",
    "com.mitchellh.ghostty", "net.kovidgoyal.kitty", "org.alacritty",
    "com.github.wez.wezterm", "co.zeit.hyper", "org.tabby",
    "com.microsoft.VSCode",
])
SYSTEM_EVENTS = "com.apple.systemevents"
FINDER = "com.apple.finder"
# Both have a scripting "run" command (checked in their .sdef files on this
# Mac). Script Editor and Automator ship no .sdef, so they aren't listed.
SHORTCUTS = frozenset(["com.apple.shortcuts", "com.apple.shortcuts.events"])
HIGH_RISK_TARGETS = TERMINALS | SHORTCUTS | {SYSTEM_EVENTS, FINDER}


def automation_risk(target: str) -> str:
    """Controlling an app reaches what it can reach (Lesson 4)."""
    return "high" if target in HIGH_RISK_TARGETS else "medium"


# Only numbers confirmed by observation on this Mac (Lesson 1 lab, step 3.5).
# Anything else prints as a plain number: a wrong label is worse than none.
AUTH_VALUES: Dict[int, str] = {0: "denied", 2: "allowed"}
AUTH_REASONS: Dict[int, str] = {2: "answered the prompt", 4: "set in System Settings"}

_PREFIX = "kTCCService"


def label(service: str) -> str:
    if service in SERVICES:
        return SERVICES[service][0]
    return service[len(_PREFIX):] if service.startswith(_PREFIX) else service


def risk(service: str) -> str:
    # An unknown service is new to us, not harmless: don't hide it.
    return SERVICES.get(service, ("", "medium"))[1]


def _lookup(table: Dict[int, str], n: Any, word: str) -> str:
    # bool is an int in Python; a stray True must not read as "value 1".
    if isinstance(n, int) and not isinstance(n, bool) and n in table:
        return table[n]
    return "{} {}".format(word, n)


def describe_value(n: Any) -> str:
    return _lookup(AUTH_VALUES, n, "value")


def describe_reason(n: Any) -> str:
    return _lookup(AUTH_REASONS, n, "reason")


def is_allowed(n: Any) -> bool:
    return describe_value(n) == "allowed"
