# ChunkLock

ChunkLock encrypts and decrypts files with authenticated encryption. The repository includes a Node.js CLI and a browser-based interface.

## Deploy the browser app to Vercel

1. Push this repository to GitHub.
2. In Vercel, choose **Add New... → Project** and import the repository.
3. Keep the project root at the repository root. Vercel reads `vercel.json` and builds the static site to `web-dist`.
4. Deploy. The app is also available locally with `npm install` followed by `npm run web:dev`.

The browser app processes files locally; it does not upload them to Vercel. Use the same passphrase and, if selected, the same keyfile to decrypt. The output filename must match the original filename used during encryption. Keep a backup of your passphrase and keyfile.

The browser app accepts files with KDF settings up to 8 operations and 256 MiB of memory. This limits resource use when opening untrusted encrypted files.

## CLI

Run `npm install`, then use `npm run build` to compile the existing CLI. The web deployment does not replace the CLI build.