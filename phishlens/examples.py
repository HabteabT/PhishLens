"""Fictional samples shared by the interface and the tests."""

EXAMPLES = [
    {
        "id": "phishing-email",
        "label": "Likely phishing",
        "content": (
            "From: PayPal Security <billing@paypa1-secure-login.example>\n"
            "Subject: Your account will be closed today\n"
            "\n"
            "Dear customer,\n"
            "\n"
            "We noticed unusual activity. Verify your account immediately or it will be "
            "suspended within 24 hours.\n"
            "Confirm your password on this page: https://paypa1-secure-login.example/verify\n"
            "\n"
            "Do not tell anyone about this message.\n"
        ),
    },
    {
        "id": "short-link",
        "label": "Suspicious link",
        "content": "https://bit.ly/club-notes",
    },
    {
        "id": "urgent-note",
        "label": "Urgent note",
        "content": "Hey, can you send the form today? It's urgent.",
    },
    {
        "id": "ordinary-note",
        "label": "Ordinary note",
        "content": (
            "Hi Sam,\n"
            "\n"
            "Can you send the notes from yesterday's study group when you have a minute? No rush.\n"
            "\n"
            "Thanks,\n"
            "Alex\n"
        ),
    },
]
