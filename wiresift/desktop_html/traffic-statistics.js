(() => {
  "use strict";

  const durationBounds = [0, 50, 100, 250, 500, 1000];
  const sizeBounds = [0, 1, 1024, 10240, 102400, 1048576];

  function distribution(values, sampleCount, bounds) {
    values.sort((left, right) => left - right);
    let offset = 0;
    const buckets = bounds.map((min, index) => {
      const max = bounds[index + 1] ?? null;
      const start = offset;
      while (offset < values.length && (max === null || values[offset] < max)) offset++;
      return { min, max, count: offset - start };
    });
    const known = values.length;
    return {
      known,
      missing: sampleCount - known,
      min: values[0] ?? null,
      p50: values[Math.ceil(known * 0.5) - 1] ?? null,
      p95: values[Math.ceil(known * 0.95) - 1] ?? null,
      max: values[known - 1] ?? null,
      buckets,
    };
  }

  function summarize(rows) {
    const statusCounts = new Map();
    const durations = [];
    const sizes = [];
    let missingStatus = 0;
    for (const row of rows) {
      const { status, durationMs, bodyBytes } = row ?? {};
      if (Number.isInteger(status) && status >= 100 && status <= 599) {
        statusCounts.set(status, (statusCounts.get(status) ?? 0) + 1);
      } else {
        missingStatus++;
      }
      if (Number.isFinite(durationMs) && durationMs >= 0) durations.push(Math.abs(durationMs));
      if (Number.isSafeInteger(bodyBytes) && bodyBytes >= 0) sizes.push(Math.abs(bodyBytes));
    }
    const statuses = [...statusCounts].sort(([left], [right]) => left - right)
      .map(([value, count]) => ({ value, count }));
    if (missingStatus) statuses.push({ value: null, count: missingStatus });
    return {
      count: rows.length,
      statuses,
      duration: distribution(durations, rows.length, durationBounds),
      size: distribution(sizes, rows.length, sizeBounds),
    };
  }

  window.WireSiftTrafficStatistics = Object.freeze({ summarize });
})();
