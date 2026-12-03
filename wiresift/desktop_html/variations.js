"use strict";

/* A bounded, deterministic plan for explicit request series in the desktop UI. */
(() => {
  const limits = Object.freeze({ positions: 4, payloads: 25, requests: 100, payloadLength: 128 });
  const modes = new Set(["sequential", "shared", "parallel", "combinations"]);

  function applyPositions(origin, message, positions, replacements, hostReference, syncHost) {
    const output = { origin, message };
    for (const field of ["origin", "message"]) {
      const edits = positions.map((position, index) => ({ ...position, replacement: replacements[index] }))
        .filter(position => position.field === field && position.replacement !== null)
        .sort((left, right) => right.start - left.start || right.end - left.end);
      for (const edit of edits) {
        output[field] = output[field].slice(0, edit.start) + edit.replacement + output[field].slice(edit.end);
      }
    }
    // Keep body edits sendable and make the byte count visible in the preview.
    const text = output.message;
    const crlfSeparator = text.indexOf("\r\n\r\n");
    const lfSeparator = text.indexOf("\n\n");
    const crlf = crlfSeparator >= 0 && (lfSeparator < 0 || crlfSeparator < lfSeparator);
    const separator = crlf ? crlfSeparator : lfSeparator;
    if (separator >= 0) {
      const body = text.slice(separator + (crlf ? 4 : 2));
      const length = new TextEncoder().encode(body).length;
      let head = text.slice(0, separator).replace(/(^|\n)(content-length:[ \t]*)[0-9]+[ \t]*(?=\r?\n|$)/gi,
        (_, line, prefix) => line + prefix + length);
      if (output.origin !== hostReference) {
        try {
          const target = new URL(output.origin);
          const authority = target.host;
          if (["http:", "https:"].includes(target.protocol) && authority) {
            if (/(^|\n)host:[ \t]*/i.test(head)) {
              if (syncHost) head = head.replace(/(^|\n)(host:[ \t]*)[^\r\n]*(?=\r?\n|$)/i,
                (_, line, prefix) => line + prefix + authority);
            } else if (syncHost) {
              head += (crlf ? "\r\n" : "\n") + "Host: " + authority;
            }
          }
        } catch {
          // The desktop parser reports an invalid destination before any send.
        }
      }
      output.message = head + text.slice(separator);
    }
    return output;
  }

  function plan({ origin, message, positions, sets, mode, hostReference = origin, syncHost = true }) {
    if (typeof origin !== "string" || typeof message !== "string" || !modes.has(mode)
        || !Array.isArray(positions) || !positions.length || positions.length > limits.positions
        || !Array.isArray(sets)) return { error: "invalid" };
    const ordered = { origin: [], message: [] };
    for (const position of positions) {
      const source = position && (position.field === "origin" ? origin : position.field === "message" ? message : null);
      if (typeof source !== "string" || !Number.isSafeInteger(position.start) || !Number.isSafeInteger(position.end)
          || position.start < 0 || position.end < position.start || position.end > source.length) return { error: "invalid" };
      ordered[position.field].push(position);
    }
    for (const ranges of Object.values(ordered)) {
      ranges.sort((left, right) => left.start - right.start || left.end - right.end);
      for (let index = 1; index < ranges.length; index++) {
        if (ranges[index].start < ranges[index - 1].end
            || ranges[index].start === ranges[index - 1].start) {
          return { error: "overlap" };
        }
      }
    }
    const usedSets = mode === "sequential" || mode === "shared" ? 1 : positions.length;
    if (sets.length < usedSets) return { error: "payloads" };
    const payloads = sets.slice(0, usedSets);
    if (payloads.some(values => !Array.isArray(values) || !values.length || values.length > limits.payloads
        || values.some(value => typeof value !== "string" || value.length > limits.payloadLength
          || /[\r\n\0]/.test(value)))) return { error: "payloads" };
    const count = mode === "sequential" ? positions.length * payloads[0].length
      : mode === "shared" ? payloads[0].length
      : mode === "parallel" ? Math.min(...payloads.map(values => values.length))
      : payloads.reduce((total, values) => total * values.length, 1);
    if (count > limits.requests) return { error: "limit", count };
    const cases = [];
    for (let index = 0; index < count; index++) {
      let replacement;
      if (mode === "sequential") {
        replacement = positions.map((_, slot) => slot === Math.floor(index / payloads[0].length)
          ? payloads[0][index % payloads[0].length] : null);
      } else if (mode === "shared") {
        replacement = positions.map(() => payloads[0][index]);
      } else if (mode === "parallel") {
        replacement = payloads.map(values => values[index]);
      } else {
        let ordinal = index;
        replacement = payloads.map(() => "");
        for (let slot = payloads.length - 1; slot >= 0; slot--) {
          replacement[slot] = payloads[slot][ordinal % payloads[slot].length];
          ordinal = Math.floor(ordinal / payloads[slot].length);
        }
      }
      cases.push({ ...applyPositions(origin, message, positions, replacement, hostReference, syncHost), payloads: replacement });
    }
    return { count, cases };
  }

  const api = Object.freeze({ limits, plan });
  if (typeof window !== "undefined") window.wiresiftVariations = api;
  if (typeof module !== "undefined") module.exports = api;
})();
