# Diagrams

Five SVG diagrams covering the architecture and key flows. They use the
drawio aesthetic (pastel fills, rounded rectangles, clean arrows) so they
render anywhere a browser can open SVG.

## Files

| File | What it shows |
|---|---|
| `01-architecture.svg` | Full system: browser ↔ nginx ↔ FastAPI ↔ worker ↔ pipelines ↔ external tools. |
| `02-scan-flow-sequence.svg` | Sequence diagram of a single scan from upload to localStorage write. |
| `03-frontend-state.svg` | React state owned by `App.jsx`, how children read it, how localStorage fits in. |
| `04-scanner-pipeline.svg` | Dockerfile + Compose pipelines: the six (or four) scanners and the aggregation step. |
| `05-image-pipeline.svg` | Image-analysis path: two input modes → skopeo/dive → threshold-based scoring. |

## Opening / editing

- Just view: open the `.svg` file in any browser.
- Edit in [draw.io](https://app.diagrams.net): use **Extras → Edit Diagram → Paste SVG**, or use **File → Import** and pick the SVG. drawio will let you move the existing shapes around as native shapes.
- Export to PNG/PDF: drawio's **File → Export As** handles this once the diagram is open.

## Colour key (consistent across all diagrams)

| Colour | Meaning |
|---|---|
| Blue (`#dae8fc`) | React frontend / browser-side |
| Green (`#d5e8d4`) | FastAPI routers / Python services |
| Yellow (`#fff2cc`) | In-process state · localStorage |
| Orange (`#ffe6cc`) | Scanner pipelines |
| Red (`#f8cecc`) | External subprocesses · public APIs |
| Purple (`#e1d5e7`) | nginx · UI components |
