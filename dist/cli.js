import { encryptFile } from "./encrypt.js";
import { decryptFileStreaming } from "./decrypt-stream.js";
import { inspectFileHeader } from "./inspect.js";
import { createKeyfile } from "./keyfile.js";
function parseKeyfileArg(args) {
    const idx = args.indexOf("--keyfile");
    return idx >= 0 ? args[idx + 1] : undefined;
}
const [, , command, ...rest] = process.argv;
const keyfile = parseKeyfileArg(rest);
const positional = rest.filter((arg, i) => {
    if (arg === "--keyfile")
        return false;
    if (i > 0 && rest[i - 1] === "--keyfile")
        return false;
    return true;
});
if (command === "gen-keyfile") {
    const [outFile] = positional;
    if (!outFile) {
        console.error("Usage: chunklock gen-keyfile <out.key>");
        process.exit(1);
    }
    await createKeyfile(outFile);
    console.log(`Keyfile written -> ${outFile}`);
}
else if (command === "inspect") {
    const [inFile] = positional;
    if (!inFile) {
        console.error("Usage: chunklock inspect <file.enc>");
        process.exit(1);
    }
    const info = await inspectFileHeader(inFile);
    console.log(JSON.stringify(info, null, 2));
}
else if (command === "encrypt") {
    const [inFile, outFile, passphrase] = positional;
    if (!inFile || !outFile || !passphrase) {
        console.error("Usage: chunklock encrypt <in> <out> <passphrase> [--keyfile <path>]");
        process.exit(1);
    }
    await encryptFile(inFile, outFile, passphrase);
    console.log(`Encrypted -> ${outFile}`);
}
else if (command === "decrypt") {
    const [inFile, outFile, passphrase] = positional;
    if (!inFile || !outFile || !passphrase) {
        console.error("Usage: chunklock decrypt <in> <out> <passphrase> [--keyfile <path>]");
        process.exit(1);
    }
    await decryptFileStreaming(inFile, outFile, passphrase, keyfile);
    console.log(`Decrypted -> ${outFile}`);
}
else {
    console.error("Commands: encrypt | decrypt | inspect | gen-keyfile");
    process.exit(1);
}
