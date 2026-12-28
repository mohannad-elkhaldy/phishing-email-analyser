# Phishing Email Analyser

Paste a suspicious email. You get a score from 0 to 100, every reason behind it, and what to do next. It reads English and Arabic.

## Try it

**Live page:** https://slumpy-grumpy.github.io/phishing-email-analyser/

Or download this repository and double-click `index.html`. There is nothing to install, and buttons load made-up data.

## Privacy

All the work happens in your browser. The page also tells the browser to block every outside connection, so it could not send your data even by mistake. Nothing is saved when you close it.

## What it checks

- **Sender:** SPF, DKIM and DMARC results, a Reply-To that goes elsewhere, borrowed company names, throwaway addresses
- **Links:** text that shows one site and opens another, bare IP addresses, shortened links, lookalike names, free hosting
- **Attachments:** files that can run code, and programs that pretend to be documents
- **Wording:** pressure, threats, requests for passwords, sign-in codes, gift cards or new bank details

Each sign adds fixed points. From 25 it is suspicious, from 60 high risk. Strong evidence adds the most. Wording adds little, because normal emails can be urgent too.

## How good is it?

The rules were improved on one set of public emails and scored on others that were kept aside.

| Test | Result |
| --- | --- |
| Phishing flagged ([phishing_pot](https://github.com/rf-peixoto/phishing_pot)) | 2,850 of 4,000 (71%) |
| Normal email wrongly flagged ([SpamAssassin](https://github.com/stdlib-js/datasets-spam-assassin)) | 72 of 2,075 (3.5%) |

The first version caught 32%. Reading the misses led to checks for impossible senders, throwaway addresses, hidden characters, wrapped links and free web hosting.

These numbers have limits. The normal emails are from the early 2000s and have no SPF, DKIM or DMARC results, so false alarms on today's mail may differ. One scam campaign can appear in both sets, which flatters the first number. Many misses are casino and dating spam in languages the word lists do not cover.

`tests/evaluate.js` lets you measure it on your own folders of emails.

## Limits

- It cannot prove that an email is safe or malicious. A message from a real account that was broken into can pass every check.
- It does not look up websites or scan attachments.
- The list of known companies in `engine.js` is short. Add the ones you deal with.

## Tests

`node --test tests/tools.test.js` with Node 20 or newer. The tests cover the demos, broken files and the privacy settings.

Built as a learning project with an AI coding assistant. The idea comes from [a video by The Social Dork](https://www.youtube.com/watch?v=nuYT-fZgAVk).
