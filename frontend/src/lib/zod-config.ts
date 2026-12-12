import { config } from "zod";

// The Content-Security-Policy enforces Trusted Types, which blocks the `new Function` zod uses to
// compile parsers. Interpreted parsing keeps validation working under that policy.
config({ jitless: true });
