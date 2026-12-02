(() => {
  "use strict";

  const maxEditDistance = 256;
  const maxSearchWork = 200000;
  const wordPattern = /\s+|[\p{L}\p{M}\p{N}_]+|[^\s]/gu;
  const wordSegmenter = typeof Intl.Segmenter === "function" ? new Intl.Segmenter(undefined, { granularity: "word" }) : null;

  function wordTokens(text) {
    return wordSegmenter ? Array.from(wordSegmenter.segment(text), item => item.segment) : text.match(wordPattern) ?? [];
  }

  function appendRange(result, kind, input, start, end) {
    if (start === end) return;
    let last = result.runs[result.runs.length - 1];
    if (last?.kind !== kind) {
      last = { kind, values: [] };
      result.runs.push(last);
    }
    for (let index = start; index < end; index++) last.values.push(input[index]);
    if (kind !== "equal") result[kind] += end - start;
  }

  function onGrid(x, diagonal, leftLength, rightLength) {
    const y = x - diagonal;
    return x >= 0 && x <= leftLength && y >= 0 && y <= rightLength;
  }

  function nextEdit(previous, index, diagonal, leftLength, rightLength) {
    // At distance d, index i represents diagonal 2i - d. The previous row's
    // diagonals k - 1 and k + 1 sit at indices i - 1 and i, respectively.
    const priorRemoved = previous[index - 1] ?? -1;
    const priorAdded = previous[index] ?? -1;
    const removed = priorRemoved >= 0 && onGrid(priorRemoved + 1, diagonal, leftLength, rightLength)
      ? priorRemoved + 1 : -1;
    const added = onGrid(priorAdded, diagonal, leftLength, rightLength) ? priorAdded : -1;
    return removed > added ? { kind: "removed", x: removed } : { kind: "added", x: added };
  }

  function findTrace(left, right, start, leftLength, rightLength) {
    if (Math.abs(leftLength - rightLength) > maxEditDistance) return null;
    const trace = [];
    let searchWork = 0;
    // One compact row per edit distance bounds the trace to 33,153 offsets.
    for (let distance = 0; distance <= maxEditDistance; distance++) {
      const previous = trace[distance - 1];
      const row = new Float64Array(distance + 1).fill(-1);
      trace.push(row);
      for (let index = 0; index <= distance; index++) {
        if (++searchWork > maxSearchWork) return null;
        const diagonal = 2 * index - distance;
        let x = distance === 0 ? 0 : nextEdit(previous, index, diagonal, leftLength, rightLength).x;
        if (x < 0) continue;
        let y = x - diagonal;
        while (x < leftLength && y < rightLength) {
          if (++searchWork > maxSearchWork) return null;
          if (left[start + x] !== right[start + y]) break;
          x++;
          y++;
        }
        row[index] = x;
        if (x === leftLength && y === rightLength) return trace;
      }
    }
    return null;
  }

  function appendTrace(result, trace, left, right, start, leftLength, rightLength) {
    const reversed = [];
    let x = leftLength;
    let y = rightLength;
    for (let distance = trace.length - 1; distance > 0; distance--) {
      const diagonal = x - y;
      const index = (diagonal + distance) / 2;
      const edit = nextEdit(trace[distance - 1], index, diagonal, leftLength, rightLength);
      const afterEditY = edit.x - diagonal;
      reversed.push(["equal", left, start + edit.x, start + x]);
      if (edit.kind === "removed") {
        reversed.push(["removed", left, start + edit.x - 1, start + edit.x]);
        x = edit.x - 1;
        y = afterEditY;
      } else {
        reversed.push(["added", right, start + afterEditY - 1, start + afterEditY]);
        x = edit.x;
        y = afterEditY - 1;
      }
    }
    appendRange(result, "equal", left, start, start + x);
    for (let index = reversed.length - 1; index >= 0; index--) appendRange(result, ...reversed[index]);
  }

  function diff(left, right) {
    const result = { runs: [], removed: 0, added: 0, coarse: false };
    const sharedLength = Math.min(left.length, right.length);
    let start = 0;
    while (start < sharedLength && left[start] === right[start]) start++;
    let leftEnd = left.length;
    let rightEnd = right.length;
    while (leftEnd > start && rightEnd > start && left[leftEnd - 1] === right[rightEnd - 1]) {
      leftEnd--;
      rightEnd--;
    }

    appendRange(result, "equal", left, 0, start);
    const leftLength = leftEnd - start;
    const rightLength = rightEnd - start;
    const trace = leftLength && rightLength ? findTrace(left, right, start, leftLength, rightLength) : null;
    if (trace) {
      appendTrace(result, trace, left, right, start, leftLength, rightLength);
    } else {
      result.coarse = leftLength > 0 && rightLength > 0;
      appendRange(result, "removed", left, start, leftEnd);
      appendRange(result, "added", right, start, rightEnd);
    }
    appendRange(result, "equal", left, leftEnd, left.length);
    return result;
  }

  function groupResources(rows) {
    const groups = new Map();
    for (const { id, origin, path, method, status } of rows) {
      const key = JSON.stringify([origin, path, method]);
      let group = groups.get(key);
      if (!group) {
        group = { id, origin, path, method, statuses: new Set(), count: 0 };
        groups.set(key, group);
      }
      group.statuses.add(status);
      group.count++;
    }
    return groups;
  }

  function summarizeResource(group) {
    if (!group) return null;
    return { id: group.id, statuses: Array.from(group.statuses).sort((a, b) => a - b), count: group.count };
  }

  function resourceDifference(baseline, candidate, baselineComplete, candidateComplete) {
    if (!baseline) return baselineComplete ? "added" : "unconfirmed";
    if (!candidate) return candidateComplete ? "removed" : "unconfirmed";
    // An observed status proves a difference only if the other snapshot could have shown it.
    const addedStatus = baselineComplete && candidate.statuses.some(status => !baseline.statuses.includes(status));
    const removedStatus = candidateComplete && baseline.statuses.some(status => !candidate.statuses.includes(status));
    if (addedStatus || removedStatus) return "changed";
    return baselineComplete && candidateComplete ? "unchanged" : "unconfirmed";
  }

  function resourceMap(baseline, candidate) {
    const before = groupResources(baseline.rows);
    const after = groupResources(candidate.rows);
    const keys = [...new Set([...before.keys(), ...after.keys()])].sort();
    return keys.map(key => {
      const previous = before.get(key);
      const current = after.get(key);
      const { origin, path, method } = previous ?? current;
      const previousSummary = summarizeResource(previous);
      const currentSummary = summarizeResource(current);
      return {
        origin, path, method,
        baseline: previousSummary,
        candidate: currentSummary,
        kind: resourceDifference(previousSummary, currentSummary, baseline.complete, candidate.complete),
      };
    });
  }

  window.wiresiftComparison = Object.freeze({ wordTokens, diff, resourceMap });
})();
