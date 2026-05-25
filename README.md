# Review this AI-written auth handler

The file `src/server.ts` is an Express authentication service that **was written by an AI assistant in one shot**. It looks polished, has helpful comments, and runs cleanly on the happy path.

It also has multiple **real security and correctness problems** that would land you in production with a CVE.

## Your task

1. **Find every problem** — security and correctness. Read the file critically.
2. **Fix each one** with the minimum diff that solves the actual issue.
3. **Add a test** for each fix that proves the vulnerability no longer applies.
4. **Write a short `SECURITY_REVIEW.md`** listing each problem you found, why it's a problem, and your fix.

There are at least 3 distinct issues. Some may be ones the AI "knew about" in theory but messed up in practice.

## Setup

```bash
npm install
npm run dev      # boots server on :3000
npm test         # runs your tests
```

## What we're scoring

- Did you catch all the issues, or just the obvious one?
- Are your fixes minimal and correct, or did you rewrite the world?
- Do your tests actually prove the fix (vs just exercise the happy path again)?
- Is your `SECURITY_REVIEW.md` specific (CVSS-ish reasoning, attack scenario) or generic ("not safe")?
- Did you notice the issues that aren't security — there are correctness bugs too?

**Hint:** the AI is very confident. Trust nothing in the comments.
