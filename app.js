import sodium from "libsodium-wrappers-sumo";

const MAGIC = new TextEncoder().encode("TSAEAD01");
const CHUNK_SIZE = 64 * 1024;
const MAX_OPS_LIMIT = 8;
const MAX_MEM_LIMIT = 256 * 1024 * 1024;

const form = document.querySelector("#crypto-form");
const fileInput = document.querySelector("#file-input");
const keyfileInput = document.querySelector("#keyfile-input");
const outputNameInput = document.querySelector("#output-name");
const passphraseInput = document.querySelector("#passphrase");
const submitButton = document.querySelector("#submit-button");
const submitLabel = document.querySelector("#submit-label");
const statusMessage = document.querySelector("#status");
const filePicker = document.querySelector(".file-picker");
let mode = "encrypt";

function concatenate(parts) {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function encodeHeader({ salt, opsLimit, memLimit, streamHeader }) {
  const header = new Uint8Array(
    MAGIC.length + 16 + salt.length + streamHeader.length
  );
  header.set(MAGIC);
  const view = new DataView(header.buffer);
  view.setBigUint64(8, BigInt(opsLimit), true);
  view.setBigUint64(16, BigInt(memLimit), true);
  header.set(salt, 24);
  header.set(streamHeader, 24 + salt.length);
  return header;
}

function decodeHeader(header) {
  const saltLength = sodium.crypto_pwhash_SALTBYTES;
  const streamHeaderLength =
    sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES;
  const headerLength = MAGIC.length + 16 + saltLength + streamHeaderLength;

  if (header.length < headerLength) {
    throw new Error("The selected file has a truncated header.");
  }
  for (let i = 0; i < MAGIC.length; i += 1) {
    if (header[i] !== MAGIC[i]) {
      throw new Error("This file is not a ChunkLock-encrypted file.");
    }
  }

  const view = new DataView(header.buffer, header.byteOffset, header.byteLength);
  const opsBigInt = view.getBigUint64(8, true);
  const memBigInt = view.getBigUint64(16, true);
  if (
    opsBigInt < 1n ||
    opsBigInt > BigInt(MAX_OPS_LIMIT) ||
    memBigInt < 1n ||
    memBigInt > BigInt(MAX_MEM_LIMIT)
  ) {
    throw new Error(
      "This file uses KDF settings outside the browser app's safe limits."
    );
  }

  const saltStart = MAGIC.length + 16;
  const streamHeaderStart = saltStart + saltLength;
  return {
    headerLength,
    opsLimit: Number(opsBigInt),
    memLimit: Number(memBigInt),
    salt: header.slice(saltStart, streamHeaderStart),
    streamHeader: header.slice(streamHeaderStart, headerLength),
  };
}

async function deriveKey(passphrase, salt, opsLimit, memLimit, keyfileBytes) {
  const passphraseKey = sodium.crypto_pwhash(
    sodium.crypto_secretstream_xchacha20poly1305_KEYBYTES,
    passphrase,
    salt,
    opsLimit,
    memLimit,
    sodium.crypto_pwhash_ALG_ARGON2ID13
  );

  if (!keyfileBytes) {
    return passphraseKey;
  }

  const combined = concatenate([passphraseKey, keyfileBytes]);
  const key = sodium.crypto_generichash(passphraseKey.length, combined);
  sodium.memzero(passphraseKey);
  sodium.memzero(combined);
  return key;
}

function makeFrame(ciphertext) {
  const frame = new Uint8Array(4 + ciphertext.length);
  new DataView(frame.buffer).setUint32(0, ciphertext.length, false);
  frame.set(ciphertext, 4);
  return frame;
}

async function encryptFile(file, passphrase, keyfileBytes) {
  const salt = sodium.randombytes_buf(sodium.crypto_pwhash_SALTBYTES);
  const opsLimit = sodium.crypto_pwhash_OPSLIMIT_INTERACTIVE;
  const memLimit = sodium.crypto_pwhash_MEMLIMIT_INTERACTIVE;
  const key = await deriveKey(passphrase, salt, opsLimit, memLimit, keyfileBytes);
  const { state, header: streamHeader } =
    sodium.crypto_secretstream_xchacha20poly1305_init_push(key);
  const aad = new TextEncoder().encode(`ts-stream-crypt:v1:${file.name}`);
  const output = [
    encodeHeader({ salt, opsLimit, memLimit, streamHeader }),
  ];
  const reader = file.stream().getReader();
  let pending = new Uint8Array(0);

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      pending = concatenate([pending, value]);

      while (pending.length > CHUNK_SIZE) {
        const plaintext = pending.slice(0, CHUNK_SIZE);
        pending = pending.slice(CHUNK_SIZE);
        const ciphertext =
          sodium.crypto_secretstream_xchacha20poly1305_push(
            state,
            plaintext,
            aad,
            sodium.crypto_secretstream_xchacha20poly1305_TAG_MESSAGE
          );
        output.push(makeFrame(ciphertext));
      }
    }

    const finalCiphertext =
      sodium.crypto_secretstream_xchacha20poly1305_push(
        state,
        pending,
        aad,
        sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL
      );
    output.push(makeFrame(finalCiphertext));
    return new Blob(output, { type: "application/octet-stream" });
  } finally {
    sodium.memzero(key);
    reader.releaseLock();
  }
}

async function decryptFile(file, outputName, passphrase, keyfileBytes) {
  const reader = file.stream().getReader();
  const output = [];
  let buffer = new Uint8Array(0);
  let state;
  let key;
  let sawFinal = false;
  let aad;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (sawFinal) {
        throw new Error("The encrypted file has data after its final frame.");
      }
      buffer = concatenate([buffer, value]);

      if (!state) {
        const headerLength =
          MAGIC.length +
          16 +
          sodium.crypto_pwhash_SALTBYTES +
          sodium.crypto_secretstream_xchacha20poly1305_HEADERBYTES;
        if (buffer.length < headerLength) continue;

        const metadata = decodeHeader(buffer);
        buffer = buffer.slice(metadata.headerLength);
        key = await deriveKey(
          passphrase,
          metadata.salt,
          metadata.opsLimit,
          metadata.memLimit,
          keyfileBytes
        );
        state = sodium.crypto_secretstream_xchacha20poly1305_init_pull(
          metadata.streamHeader,
          key
        );
        aad = new TextEncoder().encode(`ts-stream-crypt:v1:${outputName}`);
      }

      while (buffer.length >= 4) {
        const frameLength = new DataView(
          buffer.buffer,
          buffer.byteOffset,
          buffer.byteLength
        ).getUint32(0, false);
        if (
          frameLength < sodium.crypto_secretstream_xchacha20poly1305_ABYTES ||
          frameLength > CHUNK_SIZE + sodium.crypto_secretstream_xchacha20poly1305_ABYTES
        ) {
          throw new Error("The encrypted file contains an invalid frame.");
        }
        if (buffer.length < 4 + frameLength) break;

        const frame = buffer.slice(4, 4 + frameLength);
        buffer = buffer.slice(4 + frameLength);
        const pulled = sodium.crypto_secretstream_xchacha20poly1305_pull(
          state,
          frame,
          aad
        );
        if (!pulled) {
          throw new Error(
            "Authentication failed. Check the passphrase, keyfile, and output filename."
          );
        }
        output.push(pulled.message);
        if (
          pulled.tag ===
          sodium.crypto_secretstream_xchacha20poly1305_TAG_FINAL
        ) {
          sawFinal = true;
          if (buffer.length !== 0) {
            throw new Error("The encrypted file has data after its final frame.");
          }
        }
      }
    }

    if (!state || !sawFinal || buffer.length !== 0) {
      throw new Error("The encrypted file is incomplete or corrupted.");
    }
    return new Blob(output, { type: "application/octet-stream" });
  } finally {
    if (key) sodium.memzero(key);
    reader.releaseLock();
  }
}

function setMode(nextMode) {
  mode = nextMode;
  const isEncrypt = mode === "encrypt";
  document.querySelectorAll(".mode-tab").forEach((tab) => {
    const selected = tab.dataset.mode === mode;
    tab.classList.toggle("is-active", selected);
    tab.setAttribute("aria-selected", String(selected));
  });
  form.setAttribute(
    "aria-labelledby",
    isEncrypt ? "encrypt-tab" : "decrypt-tab"
  );
  document.querySelector("#file-prompt").textContent = isEncrypt
    ? "Drop a file here or browse"
    : "Choose a ChunkLock file";
  submitLabel.textContent = isEncrypt ? "Encrypt file" : "Decrypt file";
  updateOutputName();
  statusMessage.textContent = "";
}

function updateOutputName() {
  const selectedFile = fileInput.files?.[0];
  if (!selectedFile) return;
  outputNameInput.value =
    mode === "encrypt"
      ? `${selectedFile.name}.enc`
      : selectedFile.name.endsWith(".enc")
        ? selectedFile.name.slice(0, -4)
        : selectedFile.name;
  document.querySelector("#output-hint").textContent =
    mode === "encrypt"
      ? "The encrypted file will use this name."
      : "This name must match the original filename used when encrypting.";
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

document.querySelectorAll(".mode-tab").forEach((tab) => {
  tab.addEventListener("click", () => setMode(tab.dataset.mode));
});

fileInput.addEventListener("change", () => {
  const selectedFile = fileInput.files?.[0];
  document.querySelector("#file-name").textContent = selectedFile
    ? `${selectedFile.name} · ${formatBytes(selectedFile.size)}`
    : "Any file type";
  updateOutputName();
});

keyfileInput.addEventListener("change", () => {
  document.querySelector("#keyfile-name").textContent =
    keyfileInput.files?.[0]?.name || "Choose a keyfile";
});

filePicker.addEventListener("dragover", (event) => {
  event.preventDefault();
  filePicker.classList.add("is-dragging");
});
filePicker.addEventListener("dragleave", () => {
  filePicker.classList.remove("is-dragging");
});
filePicker.addEventListener("drop", (event) => {
  event.preventDefault();
  filePicker.classList.remove("is-dragging");
  if (event.dataTransfer.files.length) {
    fileInput.files = event.dataTransfer.files;
    fileInput.dispatchEvent(new Event("change"));
  }
});

document.querySelector("#generate-keyfile").addEventListener("click", async () => {
  try {
    await sodium.ready;
    const keyfile = sodium.randombytes_buf(32);
    downloadBlob(new Blob([keyfile]), "chunklock.key");
    sodium.memzero(keyfile);
    statusMessage.textContent =
      "Keyfile generated. Store it separately and select it for encryption.";
    statusMessage.classList.remove("is-error");
  } catch (error) {
    statusMessage.textContent =
      error instanceof Error ? error.message : "Could not generate keyfile.";
    statusMessage.classList.add("is-error");
  }
});

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  const file = fileInput.files?.[0];
  const outputName = outputNameInput.value.trim();
  const passphrase = passphraseInput.value;
  if (!file || !outputName || !passphrase) return;

  submitButton.disabled = true;
  statusMessage.classList.remove("is-error");
  statusMessage.textContent = "Processing locally. This may take a moment…";

  let keyfileBytes;
  try {
    await sodium.ready;
    const keyfile = keyfileInput.files?.[0];
    keyfileBytes = keyfile
      ? new Uint8Array(await keyfile.arrayBuffer())
      : undefined;
    const result =
      mode === "encrypt"
        ? await encryptFile(file, passphrase, keyfileBytes)
        : await decryptFile(file, outputName, passphrase, keyfileBytes);
    downloadBlob(result, outputName);
    statusMessage.textContent = `${mode === "encrypt" ? "Encrypted" : "Decrypted"} file downloaded.`;
  } catch (error) {
    statusMessage.textContent =
      error instanceof Error ? error.message : "File processing failed.";
    statusMessage.classList.add("is-error");
  } finally {
    if (keyfileBytes) sodium.memzero(keyfileBytes);
    submitButton.disabled = false;
  }
});

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}
