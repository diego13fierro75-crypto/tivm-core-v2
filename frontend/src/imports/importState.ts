export const cancellableImportStates = new Set([
  "AWAITING_SOURCE_SELECTION",
  "STORED",
  "PROFILED",
  "AWAITING_MAPPING",
  "VALIDATED",
  "AWAITING_CLASSIFICATION_REVIEW",
  "TECHNICAL_PREVIEW_READY",
  "ASSET_RESOLUTION_COMPLETED",
  "HISTORICAL_COMPARISON_READY",
  "READY_TO_PUBLISH",
]);

export const terminalImportStates = new Set([
  "COMPLETED",
  "COMPLETED_WITH_QUARANTINE",
  "FAILED_BEFORE_PUBLISH",
  "CANCELLED_BEFORE_PUBLISH",
]);

export function importStateLabel(state: string) {
  const labels: Record<string, string> = {
    RECEIVED: "Recibida",
    AWAITING_SOURCE_SELECTION: "Pendiente de seleccionar fuente",
    STORED: "Pendiente de análisis",
    PROFILING: "Analizando archivo",
    PROFILED: "Análisis completado",
    AWAITING_MAPPING: "Pendiente de mapping",
    PARSING: "Procesando registros",
    PARSED: "Registros procesados",
    VALIDATING: "Validando registros",
    VALIDATED: "Validación completada",
    AWAITING_CLASSIFICATION_REVIEW: "Pendiente de clasificación",
    TECHNICAL_PREVIEW_READY: "Preview técnico listo",
    RESOLVING_ASSETS: "Correlacionando activos",
    ASSET_RESOLUTION_COMPLETED: "Activos correlacionados",
    HISTORICAL_COMPARISON_READY: "Pendiente de aprobación",
    READY_TO_PUBLISH: "Pendiente de publicación",
    PUBLISHING: "Publicando",
    COMPLETED: "Completada",
    COMPLETED_WITH_QUARANTINE: "Completada con incidencias",
    PUBLICATION_INTERRUPTED: "Publicación interrumpida",
    FAILED_BEFORE_PUBLISH: "Finalizada con error",
    CANCELLED_BEFORE_PUBLISH: "Cancelada",
  };
  return labels[state] ?? state;
}

export function importNextStepLabel(state: string) {
  const labels: Record<string, string> = {
    AWAITING_SOURCE_SELECTION: "Seleccionar fuente",
    STORED: "Analizar archivo",
    PROFILED: "Procesar archivo",
    AWAITING_MAPPING: "Completar mapping",
    VALIDATED: "Esperar preparación del preview técnico",
    AWAITING_CLASSIFICATION_REVIEW: "Resolver clasificación requerida",
    TECHNICAL_PREVIEW_READY: "Correlacionar activos",
    ASSET_RESOLUTION_COMPLETED: "Preparar comparación",
    HISTORICAL_COMPARISON_READY: "Aprobar importación",
    READY_TO_PUBLISH: "Publicar",
  };
  if (terminalImportStates.has(state)) return "Sin acciones pendientes";
  return labels[state] ?? "Esperar a que finalice la operación activa";
}

export function reportStateLabel(state: string, sourceCode: string) {
  if (state === "INTEGRITY_ERROR") return "Error de integridad";
  if (sourceCode === "GREENBONE_OPENVAS") {
    if (state === "COMPLETED") return "Publicada";
    if (state === "COMPLETED_WITH_QUARANTINE") return "Publicada con incidencias";
  }
  return importStateLabel(state);
}

export function reportNextStepLabel(state: string, sourceCode: string) {
  if (state === "INTEGRITY_ERROR") return "Revisión técnica requerida";
  if (sourceCode === "GREENBONE_OPENVAS" &&
      (state === "COMPLETED" || state === "COMPLETED_WITH_QUARANTINE")) {
    return "Publicación finalizada";
  }
  return importNextStepLabel(state);
}
