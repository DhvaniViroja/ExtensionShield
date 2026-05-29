PERMISSION_WEIGHTS = {

    "cookies": 25,

    "history": 20,

    "webRequest": 30,

    "webRequestBlocking": 35,

    "tabs": 15,

    "debugger": 40,

    "nativeMessaging": 50,

    "downloads": 10,

    "clipboardRead": 15,

    "scripting": 20,

    "userScripts": 20,

    "declarativeNetRequest": 15,

    "activeTab": 10,

    "storage": 5,

    "offscreen": 10
}


def calculate_risk(risky_permissions):

    score = 0

    for permission in risky_permissions:

        score += PERMISSION_WEIGHTS.get(permission, 5)

    if score > 100:
        score = 100

    if score >= 70:
        level = "HIGH"

    elif score >= 40:
        level = "MEDIUM"

    else:
        level = "LOW"

    return {

        "score": score,

        "level": level
    }