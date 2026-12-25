# ChunkLock

ChunkLock is a private file-encryption tool with both a browser interface and a Node.js command-line interface. It encrypts files into authenticated chunks and keeps the original filename protected as associated data, so renamed or altered ciphertext is detected during decryption.

## Features

- Browser-based encryption and decryption with no file uploads
- Optional 32-byte keyfiles for two-factor file protection
- Argon2id passphrase derivation
- XChaCha20-Poly1305 authenticated streaming encryption
- 64 KiB plaintext chunks
- CLI support for encryption, decryption, keyfile generation, and header inspection

> ChunkLock is a small, local cryptography tool, not a substitute for a professionally audited security product. Store passphrases and keyfiles securely.

## Try it in the browser

```powershell
npm install
npm run web:dev
```

Open the local URL printed by Vite. Choose **Encrypt**, select a file, enter a passphrase, and optionally attach or generate a keyfile. ChunkLock processes the file on your device and downloads the result.

To decrypt:

1. Select **Decrypt**.
2. Choose the `.enc` file.
3. Enter the same passphrase and keyfile used during encryption.
4. Set **Output file name** to the original filename.

The browser and CLI use the same encrypted format. The browser therefore accepts CLI-generated ciphertext, and the CLI can decrypt browser-generated ciphertext when the filename and credentials are specified correctly.

### Browser safety limits

To limit resource use with untrusted files, the browser interface rejects encrypted headers that specify more than 8 Argon2 operations or 256 MiB of memory.

## CLI

Build the CLI once after installing dependencies:

```powershell
npm install
npm run build
npm link
```

You can then run the `chunklock` command. For source-tree development without linking, use `npm run dev -- <command> ...`.

### Encrypt a file

```powershell
chunklock encrypt report.pdf report.pdf.enc "your-passphrase"
```

The encrypted output uses a new filename, but the original input basename (`report.pdf`) is authenticated and must be used as the basename of the output file during decryption:

```powershell
chunklock decrypt report.pdf.enc report.pdf "your-passphrase"
```

### Generate and use a keyfile

```powershell
chunklock gen-keyfile backup.key
chunklock decrypt report.pdf.enc report.pdf "your-passphrase" --keyfile backup.key
```

Generate the keyfile before encryption in the browser. Keep the keyfile separate from the encrypted file.

CLI encryption currently derives its key from the passphrase only. Use the browser interface if the encrypted file must include an optional keyfile, or use `--keyfile` when decrypting with the CLI.

### Inspect an encrypted file

```powershell
chunklock inspect report.pdf.enc
```

This prints the encrypted file header metadata as JSON without decrypting the file.

## Build and test

```powershell
npm run build
npm run web:build
npm test
```

- `npm run build` compiles the CLI into `dist/`
- `npm run web:build` creates the static browser deployment in `web-dist/`
- `npm test` runs the tamper-detection test

## Deploy the browser app

Push the repository to GitHub, import it into Vercel, and keep the project root at the repository root. The included `vercel.json` runs `npm run web:build` and publishes `web-dist`.

No server receives the file contents, passphrase, or keyfile. Decryption and encryption are performed entirely in the browser.
