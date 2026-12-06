// FAKE credentials, planted on purpose to demonstrate the secret scanner.
// None of these are real — do not report them, do not rotate them, they
// were never valid. See demo/README.md for how this file is used.
//
// Deliberately NOT using a Stripe-style key here: Stripe's live-key format
// is just a prefix + length with no checksum, so a placeholder like
// "sk_live_FAKE..." is indistinguishable from a real one to GitHub's own
// push-protection secret scanner, which blocks the push outright. The two
// examples below are enough to demonstrate the gate without tripping that.

const githubToken = "ghp_FAKEFAKEFAKEFAKEFAKEFAKEFAKE12345678";
const awsAccessKey = "AKIAFAKEFAKEFAKEFAKE";
