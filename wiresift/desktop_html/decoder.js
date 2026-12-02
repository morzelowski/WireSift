(() => {
  "use strict";

  const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  const utf8Encoder = new TextEncoder();
  const asciiWhitespace = /[\t\n\f\r ]/g;

  function radixCodec(radix, width, invalidDigit) {
    return {
      encode: bytes => Array.from(bytes, byte => byte.toString(radix).padStart(width, "0")).join(" "),
      decode(bytes) {
        const digits = utf8Decoder.decode(bytes).replace(asciiWhitespace, "");
        if (digits.length % width !== 0 || invalidDigit.test(digits)) throw new TypeError("Invalid byte digits");
        const output = new Uint8Array(digits.length / width);
        for (let index = 0; index < output.length; index++) {
          const offset = index * width;
          const byte = Number.parseInt(digits.slice(offset, offset + width), radix);
          if (byte > 255) throw new TypeError("Byte out of range");
          output[index] = byte;
        }
        return output;
      },
    };
  }

  const binary = radixCodec(2, 8, /[^01]/);
  const octal = radixCodec(8, 3, /[^0-7]/);

  const characterEscapes = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
  const characterReference = /&(?:#[0-9]+|#[xX][0-9a-fA-F]+|[A-Za-z][A-Za-z0-9]*);/g;

  const html = {
    encode: bytes => utf8Decoder.decode(bytes).replace(/[&<>"']/g, character => characterEscapes[character]),
    decode(bytes) {
      const text = utf8Decoder.decode(bytes);
      const template = document.createElement("template");
      const values = new Map();
      const decoded = text.replace(characterReference, reference => {
        if (!values.has(reference)) {
          // Only a matched reference enters the detached attribute. Attribute parsing keeps
          // an unknown reference literal rather than decoding one of its legacy prefixes.
          template.innerHTML = `<span data-reference="${reference}"></span>`;
          values.set(reference, template.content.firstElementChild.getAttribute("data-reference"));
        }
        return values.get(reference);
      });
      return utf8Encoder.encode(decoded);
    },
  };

  const supportsGzip = typeof globalThis.CompressionStream === "function" && typeof globalThis.DecompressionStream === "function";
  const gzipChunkSize = 1024;

  function checkCancellation(signal) {
    if (signal?.aborted) throw new DOMException("GZIP operation cancelled", "AbortError");
  }

  async function gzipBytes(Stream, bytes, limitBytes, signal) {
    if (!supportsGzip) throw new TypeError("GZIP streams are unavailable");
    if (!Number.isSafeInteger(limitBytes) || limitBytes < 0) throw new RangeError("Invalid GZIP output limit");
    checkCancellation(signal);
    let offset = 0;
    const source = new ReadableStream({
      pull(controller) {
        // Bound each input chunk so a small compressed file cannot expand all at once.
        const end = Math.min(offset + gzipChunkSize, bytes.length);
        if (end > offset) controller.enqueue(bytes.subarray(offset, end));
        offset = end;
        if (offset === bytes.length) controller.close();
      },
    });
    const reader = source.pipeThrough(new Stream("gzip"), { signal }).getReader();
    const chunks = [];
    let total = 0;
    try {
      for (;;) {
        const { value, done } = await reader.read();
        checkCancellation(signal);
        if (done) break;
        if (value.byteLength > limitBytes - total) throw new RangeError("GZIP output is too large");
        chunks.push(value);
        total += value.byteLength;
      }
    } catch (error) {
      await reader.cancel().catch(() => {});
      checkCancellation(signal);
      throw error;
    } finally {
      reader.releaseLock();
    }

    const output = new Uint8Array(total);
    let written = 0;
    for (const chunk of chunks) {
      output.set(chunk, written);
      written += chunk.byteLength;
    }
    return output;
  }

  const gzip = {
    encode: (bytes, limitBytes, signal) => gzipBytes(globalThis.CompressionStream, bytes, limitBytes, signal),
    decode: (bytes, limitBytes, signal) => gzipBytes(globalThis.DecompressionStream, bytes, limitBytes, signal),
  };

  window.wiresiftDecoder = Object.freeze({ binary, octal, html, gzip, supportsGzip });
})();
