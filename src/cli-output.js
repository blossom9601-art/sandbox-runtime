function cell(value) {
  if (value === null || value === undefined || value === "") return "-";
  if (Array.isArray(value)) return value.length ? value.join(",") : "-";
  return String(value).replace(/[\r\n\t]+/g, " ").trim() || "-";
}

export function renderTable(headers, rows) {
  if (!Array.isArray(headers) || headers.length === 0) {
    throw new TypeError("Table headers are required.");
  }
  if (!Array.isArray(rows)) throw new TypeError("Table rows must be an array.");
  const matrix = [headers, ...rows].map((row) => {
    if (!Array.isArray(row) || row.length !== headers.length) {
      throw new TypeError("Every table row must match the header width.");
    }
    return row.map(cell);
  });
  const widths = headers.map((_, column) =>
    Math.max(...matrix.map((row) => row[column].length)),
  );
  return matrix
    .map((row) => row
      .map((value, column) =>
        column === row.length - 1 ? value : value.padEnd(widths[column]),
      )
      .join("  "))
    .join("\n");
}

export function formatBytes(value) {
  const bytes = Number(value);
  if (!Number.isFinite(bytes) || bytes < 0) return "-";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let amount = bytes;
  let unit = 0;
  while (amount >= 1024 && unit < units.length - 1) {
    amount /= 1024;
    unit += 1;
  }
  return `${amount >= 10 || unit === 0 ? amount.toFixed(0) : amount.toFixed(1)} ${units[unit]}`;
}
