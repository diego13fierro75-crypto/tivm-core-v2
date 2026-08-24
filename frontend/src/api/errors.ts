export type ApiErrorBody = {
  detail?: string;
  code?: string;
};

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(status: number, code?: string) {
    super(safeMessage(status, code));
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

export class NetworkError extends Error {
  constructor() {
    super("No fue posible conectar con el servicio.");
    this.name = "NetworkError";
  }
}

export function safeMessage(status: number, code?: string): string {
  if (status === 401) return "Tu sesión terminó. Vuelve a iniciar sesión.";
  if (status === 403 && code === "CREDENTIAL_REMEDIATION_REQUIRED") {
    return "Debes actualizar tu credencial para continuar.";
  }
  if (status === 403) return "No tienes acceso suficiente para ver este contenido.";
  if (status === 404) return "No encontrado o no disponible.";
  if (status === 409 && code === "CANCELLED_IMPORT_REUPLOAD_BLOCKED") {
    return "Esta importación fue cancelada y no puede reactivarse. El reupload requiere una operación explícita de reprocesamiento todavía no disponible.";
  }
  if (status === 409) return "La operación entró en conflicto. Revisa el estado e inténtalo de nuevo.";
  if (status === 413) return "El archivo supera el tamaño máximo permitido.";
  if (status === 415 && code === "XLS_SUPPORT_NOT_ENABLED") {
    return "El formato XLS todavía no está habilitado.";
  }
  if (status === 415) return "El contenido del archivo no está permitido o no es compatible.";
  if (status === 422) return "La solicitud no es válida. Revisa los filtros o datos ingresados.";
  if (status === 503) return "El servicio no está disponible temporalmente.";
  return "Ocurrió un error inesperado.";
}

export function isApiError(error: unknown, status?: number): error is ApiError {
  return error instanceof ApiError && (status === undefined || error.status === status);
}
