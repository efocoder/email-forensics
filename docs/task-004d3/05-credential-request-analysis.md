# Credential request analysis

EF-0011 triggers for a supported English action verb (send/email/share/disclose/provide/give/submit/enter/type/supply) and a credential object in one sentence-like segment. A specific warning/prohibition pattern is evaluated first and suppresses the disclosure request classification for that segment. Examples covered include “Never share your password”, “Do not disclose your OTP”, and “We will never ask for your password”.

A static password input is emitted as a descriptive content observation only; it does not trigger EF-0011. The rule does not prove that anyone entered or disclosed credentials, and it does not yet associate each request to a specific link/form destination. Ordinary sign-in wording, complex negation, indirect requests, quoted content not marked with supported conventions, and languages other than English remain limitations.
