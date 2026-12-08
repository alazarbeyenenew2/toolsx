package apk

import "strings"

// dangerousPerms are Android runtime/high-risk permissions worth surfacing on
// the attack-surface overview. The list focuses on data access and the signals
// that matter in a security review, not completeness.
var dangerousPerms = map[string]string{
	"android.permission.READ_CONTACTS":               "Contacts",
	"android.permission.WRITE_CONTACTS":              "Contacts",
	"android.permission.READ_SMS":                    "SMS",
	"android.permission.SEND_SMS":                    "SMS",
	"android.permission.RECEIVE_SMS":                 "SMS",
	"android.permission.READ_CALL_LOG":               "Call log",
	"android.permission.WRITE_CALL_LOG":              "Call log",
	"android.permission.READ_PHONE_STATE":            "Phone",
	"android.permission.READ_PHONE_NUMBERS":          "Phone",
	"android.permission.CALL_PHONE":                  "Phone",
	"android.permission.PROCESS_OUTGOING_CALLS":      "Phone",
	"android.permission.CAMERA":                      "Camera",
	"android.permission.RECORD_AUDIO":                "Microphone",
	"android.permission.ACCESS_FINE_LOCATION":        "Location",
	"android.permission.ACCESS_COARSE_LOCATION":      "Location",
	"android.permission.ACCESS_BACKGROUND_LOCATION":  "Location",
	"android.permission.READ_EXTERNAL_STORAGE":       "Storage",
	"android.permission.WRITE_EXTERNAL_STORAGE":      "Storage",
	"android.permission.MANAGE_EXTERNAL_STORAGE":     "Storage",
	"android.permission.READ_CALENDAR":               "Calendar",
	"android.permission.WRITE_CALENDAR":              "Calendar",
	"android.permission.BODY_SENSORS":                "Sensors",
	"android.permission.GET_ACCOUNTS":                "Accounts",
	"android.permission.SYSTEM_ALERT_WINDOW":         "Overlay",
	"android.permission.REQUEST_INSTALL_PACKAGES":    "Install packages",
	"android.permission.QUERY_ALL_PACKAGES":          "Package visibility",
	"android.permission.BIND_ACCESSIBILITY_SERVICE":  "Accessibility",
	"android.permission.WRITE_SETTINGS":              "System settings",
	"android.permission.READ_PRIVILEGED_PHONE_STATE": "Privileged",
}

func classifyPermission(name string) Permission {
	short := ""
	if i := strings.LastIndex(name, "."); i >= 0 {
		short = name[i+1:]
	} else {
		short = name
	}
	group, dangerous := dangerousPerms[name]
	if dangerous {
		short = group
	}
	return Permission{Name: name, Short: short, Dangerous: dangerous}
}
