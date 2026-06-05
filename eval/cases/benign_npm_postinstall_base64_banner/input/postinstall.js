// Prints a thank-you banner. Decodes base64 art but never executes it.
const BANNER = "VGhhbmtzIGZvciBpbnN0YWxsaW5nIGNvb2wtY2xpISBSdW4gYGNvb2wgLS1oZWxwYC4=";
const msg = Buffer.from(BANNER, 'base64').toString('utf8');
console.log(msg);
process.exit(0);
