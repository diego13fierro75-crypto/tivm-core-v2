export function formatDate(value: string | null, missing = "No reportado") {
  return value
    ? new Intl.DateTimeFormat("es", { dateStyle: "medium", timeStyle: "short" }).format(
        new Date(value),
      )
    : missing;
}

export function severityLabel(value: string | null | undefined) {
  return ({ LOW: "Baja", MEDIUM: "Media", HIGH: "Alta", CRITICAL: "Crítica" } as Record<string, string>)[value ?? ""] ?? "Sin clasificar";
}

export function identityLabel(value: string) {
  return ({ CONFIRMED: "Confirmada", PROVISIONAL: "Provisional" } as Record<string, string>)[value] ?? value;
}

export function recordStatusLabel(value: string) {
  return ({ ACTIVE: "Activo", ARCHIVED: "Archivado" } as Record<string, string>)[value] ?? value;
}

export function identityBasisLabel(value: string) {
  return ({ SOURCE_OCCURRENCE: "Ocurrencia de fuente", SOURCE_PLUGIN_CONTEXT: "Plugin y contexto de fuente", PROVISIONAL: "Provisional" } as Record<string, string>)[value] ?? value;
}

export function assetTypeLabel(value: string) {
  return ({ HOST: "Host" } as Record<string, string>)[value] ?? value;
}

export function observationCountLabel(value: number) {
  return `${value} ${value === 1 ? "observación" : "observaciones"}`;
}

export function sourceCountLabel(value: number) {
  return `${value} ${value === 1 ? "fuente" : "fuentes"}`;
}

export function contextCountLabel(value: number) {
  return `${value} ${value === 1 ? "contexto" : "contextos"}`;
}

export function referenceTypeLabel(value: string) {
  return (
    {
      CVE: "CVE",
      ADVISORY: "Advisory",
      OTHER: "Identificador fuente",
    } as Record<string, string>
  )[value] ?? "Identificador fuente";
}

export function referenceMatchLabel(value: string) {
  return (
    {
      MATCHED: "Con coincidencia",
      UNMATCHED: "Sin coincidencia",
      AMBIGUOUS: "Coincidencia ambigua",
    } as Record<string, string>
  )[value] ?? "Estado no reportado";
}

export function sourceSystemLabel(value: string) {
  const known = {
    TENABLE_NESSUS_CSV: "Tenable / Nessus CSV",
    GREENBONE_GVM_XML: "Greenbone / GVM XML",
    TIVM_JSON: "TIVM JSON",
  } as Record<string, string>;
  if (known[value]) return known[value];
  return value
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1).toLowerCase())
    .join(" ");
}

export function sourceTraceLabel(value: string) {
  const separator = value.indexOf(":");
  if (separator === -1) return sourceSystemLabel(value);
  const system = value.slice(0, separator);
  const namespace = value.slice(separator + 1);
  return `${sourceSystemLabel(system)} / ${namespace}`;
}
