"""Renderizador PDF mínimo y determinista para el Acta de importación v2."""

from __future__ import annotations

from collections.abc import Sequence


def _safe_text(value: object) -> str:
    text = str(value).replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    return text.encode("latin-1", errors="replace").decode("latin-1")


def _page_stream(lines: Sequence[str]) -> bytes:
    commands = ["BT", "/F1 10 Tf", "46 790 Td", "13 TL"]
    for index, line in enumerate(lines):
        if index:
            commands.append("T*")
        commands.append(f"({_safe_text(line)}) Tj")
    commands.append("ET")
    return "\n".join(commands).encode("latin-1")


def render_import_act(lines: Sequence[str]) -> bytes:
    """Genera un PDF 1.4 válido sin timestamps variables ni metadata sensible."""
    pages = [lines[index : index + 54] for index in range(0, len(lines), 54)] or [[]]
    objects: list[bytes] = [b"", b""]
    page_ids: list[int] = []
    for page in pages:
        page_id = len(objects) + 1
        stream_id = page_id + 1
        page_ids.append(page_id)
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            f"/Resources << /Font << /F1 {2 + len(pages) * 2 + 1} 0 R >> >> "
            f"/Contents {stream_id} 0 R >>".encode()
        )
        stream = _page_stream(page)
        objects.append(
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n" + stream + b"\nendstream"
        )
    font_id = len(objects) + 1
    objects.append(
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    )
    objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
    kids = " ".join(f"{page_id} 0 R" for page_id in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()
    assert font_id == 2 + len(pages) * 2 + 1

    output = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for number, body in enumerate(objects, start=1):
        offsets.append(len(output))
        output.extend(f"{number} 0 obj\n".encode())
        output.extend(body)
        output.extend(b"\nendobj\n")
    xref = len(output)
    output.extend(f"xref\n0 {len(objects) + 1}\n".encode())
    output.extend(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        output.extend(f"{offset:010d} 00000 n \n".encode())
    output.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    return bytes(output)
