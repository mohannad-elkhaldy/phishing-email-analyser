"use strict";
// Made-up emails. Names are invented, links end in .example and IP addresses are reserved for examples, so nothing works.
const EMAILS = {
  "Obvious phishing": `From: "Prize Desk" <winner@promo-99x4k2m7q1.example>
Subject: URGENT!!! You have won

You have won a phone. Claim your prize within 24 hours.
Verify your card at http://203.0.113.9/claim
Open Prize_Form.pdf.exe to start.`,
  "Careful phishing": `From: "Rana Haddad, HR" <rana.haddad@northwind-people.example>
Reply-To: hr.forms@mail-desk.example
Subject: Updated leave policy for you to sign
Authentication-Results: mx.home.example; spf=pass; dkim=none; dmarc=none

Hi,

The new leave policy is ready. Please read it and sign before end of day so your balance carries over.

[northwind.example/hr/policy](https://northwind-docs.example/sign)

If it asks, confirm your account login to open it.

Rana`,
  "Fake Microsoft 365 warning": `From: "Microsoft 365 Team" <security@m365-notice.example>
Subject: Your mailbox will be suspended
Authentication-Results: mx.home.example; spf=softfail; dkim=none; dmarc=fail

We saw a new sign-in. Your account will be locked within 12 hours.

Verify your password here: https://microsoft-login-check.example/session

Then reply with the verification code we send to your phone.`,
  "Fake parcel": `From: "Falcon Parcel" <notice@track-update.example>
Reply-To: help@inbox-desk.example
Subject: عاجل: طردك متوقف

Your parcel is on hold. A fee of AED 9 is due immediately.
يرجى تحديث بيانات بطاقتك خلال 24 ساعة
https://bit.ly/-made-up-for-this-demo-`,
  "Fake invoice from a boss": `From: "Omar Saleh (CEO)" <omar.saleh.office@quickmail.example>
Subject: Quick favour

Are you at your desk? I'm in a meeting and can't take calls.

The supplier sent new bank details. Please pay the attached invoice to the updated account today and keep this between us.

Omar`,
  "Normal email": `From: "Lina" <lina@gardenclub.example>
Subject: Saturday plant swap
Authentication-Results: mx.home.example; spf=pass; dkim=pass; dmarc=pass

Hi all,

The plant swap is on Saturday at 10. Bring cuttings if you have any, and a chair.
Details are here: https://gardenclub.example/swap

See you there,
Lina`,
};
if (typeof module !== "undefined") module.exports = { EMAILS };
