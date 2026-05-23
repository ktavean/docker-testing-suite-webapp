# Structura Lucrării de Licență

**Universitatea Titu Maiorescu — Facultatea de Informatică**
**Sesiunea iunie–iulie 2026**

**Tema:** Întărirea securității imaginilor Docker

---

## Titlu propus

> **Întărirea Securității Imaginilor Docker prin Auditare Multi-Scanner Automatizată și Remediere Asistată — Docker Hardening Hub**

---

## Estimare pagini per capitol

| Secțiune | Pagini |
|---|---:|
| Introducere | 3 |
| Cap. 1 — Fundamente teoretice ale securității containerelor | 9-11 |
| Cap. 2 — Tehnologii și instrumente utilizate | 6-8 |
| Cap. 3 — Proiectarea și implementarea motorului de scanare | 9-11 |
| Cap. 4 — Motorul de remediere automată | 6-8 |
| Cap. 5 — Interfața, evaluarea și aderarea la DevSecOps | 7-9 |
| Concluzii | 2 |
| **Total** | **42-52** |

---

# Introducere (3 pagini)

1. Context: containerizarea ca standard de facto, suprafața de atac a imaginilor neauditate.
2. Problema: vulnerabilitățile sunt răspândite (citat statistic din Shu et al. 2017).
3. Soluții existente — într-un paragraf: Hadolint, Trivy, Snyk, Aqua, Docker Bench. Limita comună: fragmentare + lipsa remedierii automate.
4. Originalitatea proiectului — patru componente integrate:
   - Matrice de aplicabilitate cu activare automată a scanerelor relevante
   - Motor de remediere bi-modal pentru Dockerfile și docker-compose
   - Politică non-gating pentru CVE-uri în pachete sistem
   - Emitere SBOM CycloneDX conform EO 14028 / EU CRA
5. Prezentarea capitolelor.
6. Contribuții personale enumerate explicit.

---

# Capitolul 1 — Fundamente Teoretice ale Securității Containerelor (9-11 pagini)

## 1.1. Anatomia unei imagini Docker

- Modelul de straturi Union File System
- OCI Image Specification: manifest, digest, layer caching
- Vectori de atac tipici: imagine de bază compromisă, dependențe vulnerabile, secrete în straturi, privileged, capability-uri excesive, Docker socket mount
- *Figura 1.1 — straturile unei imagini Docker*

## 1.2. Standardul CIS Docker Benchmark

- Originea și autoritatea standardului
- Capitol 4 (Container Images and Build Files): regulile relevante pentru Dockerfile
- Capitol 5 (Container Runtime): regulile aplicabile pe docker-compose
- Politica de gating pe severitate: critical → blocant, warning → atențional
- *Tabel 1.1 — regulile critice abordate*

## 1.3. Vulnerabilități și Software Bill of Materials

- Surse de vulnerabilități: NVD, OSV.dev, GHSA — caracteristici comparative
- Cazul Log4Shell ca motivație pentru SBOM
- Formate SBOM: SPDX, CycloneDX
- Cadrul normativ: EO 14028, EU CRA 2024/2847, NIS2

## 1.4. Paradigma DevSecOps

- Principiul shift-left
- Cele trei stadii canonice: Pre-Build, Build/Config, Post-Build
- Regula severității cu trei niveluri și politica fail-fast

---

# Capitolul 2 — Tehnologii și Instrumente Utilizate (6-8 pagini)

## 2.1. Arhitectura generală: SPA + API + Worker

- Trei straturi: React SPA, FastAPI/asyncio, worker independent
- Comunicare prin Server-Sent Events pentru streaming evenimente
- *Figura 2.1 — diagrama arhitecturală*

## 2.2. Stack-ul tehnologic

### 2.2.1. Python 3.12 + FastAPI + asyncio

- De ce FastAPI vs Flask/Django
- Validare automată cu Pydantic
- Suport nativ pentru SSE

### 2.2.2. React 18 + Vite + TypeScript

- Componente funcționale, hook-uri, lazy loading
- Vite ca build tool și dev server
- TypeScript pentru contractul interfață-backend

### 2.2.3. nginx ca reverse proxy

- Servire SPA + proxy `/api/`
- Limita diferențiată per route pentru upload tarball

### 2.2.4. Podman pentru containerizare rootless

- Daemonless, compatibil OCI, fără proces root pe host

## 2.3. Instrumente de scanare integrate

- Hadolint: linter Dockerfile
- Trivy: config, secret, image, SBOM
- Dive: analiza eficienței straturilor

## 2.4. Justificarea arhitecturii stateless

- Niciun scan persistat pe server
- Persistență prin localStorage
- Compromis: lipsa sincronizării între dispozitive

---

# Capitolul 3 — Proiectarea și Implementarea Motorului de Scanare (9-11 pagini)

## 3.1. Arhitectura motorului

- Worker asincron + dispatch după tipul jobului
- Trei moduri: source-only, image-only, combined
- *Figura 3.1 — fluxul de procesare al unui job*

## 3.2. Modelul de scoring

- Categoriile de findings și severitate
- Verdictul final: APPROVED / WARNING / POLICY_REJECTED
- Politica non-gating pentru CVE-uri în pachete sistem — decizie deliberată
- Argument: CVE-urile sunt frecvent nereparabile pe termen scurt; hard-gating ar forța ignorarea instrumentului
- *Tabel 3.1 — categorii vs politica de gating*

## 3.3. Matricea de aplicabilitate

- Mecanism declarativ prin care fiecare scanner declară pentru ce tipuri de input este relevant
- Stări: aplicabil, neaplicabil, redundant
- Cazul redundanței: când o scanare mai puternică acoperă rezultatul altui scanner

## 3.4. CIS Docker Benchmark Advisor

- Implementare proprie pentru analiza statică a Dockerfile-urilor și a fișierelor compose
- Parser pentru Dockerfile multi-stage cu scoping pe stadiul final
- Regulile critice implementate: 4.1, 4.6, 4.11, 5.4, 5.5, 5.32
- Integrare cu fluxul global de scanare

## 3.5. Wrapper-ele pentru scannerele externe

- Invocare CLI uniformizată în subprocess asincron
- Parsing JSON cu mapare la formatul intern de evenimente
- Trivy în trei moduri: config, secret, image (pre-build și post-build)

## 3.6. Scanner-ul OSV cu fallback NVD

- Parser pentru directive RUN (apt, apk, pip, npm)
- Query OSV pentru ecosisteme cunoscute, NVD ca fallback
- Politică de skip pentru pachetele fără pin de versiune — decizie pentru reducerea zgomotului

## 3.7. Streaming-ul evenimentelor cu Server-Sent Events

- Argumentare SSE vs WebSocket
- Formatul evenimentelor și agregarea finală în scan record

## 3.8. Generarea SBOM CycloneDX

- A doua invocare Trivy în format CycloneDX
- Embedding inline în SSE pentru download direct din UI
- Aderență la EO 14028 și EU CRA

---

# Capitolul 4 — Motorul de Remediere Automată (6-8 pagini)

## 4.1. Modelul cu niveluri de încredere

- HIGH: aplicabil automat
- MEDIUM: necesită confirmare
- LOW: doar sugestie
- *Tabel 4.1 — niveluri vs decizie operațională*

## 4.2. Remediere pentru Dockerfile

- Abordare text-based pentru păstrarea formatării și a comentariilor
- Fixerele HIGH: USER non-root, COPY peste ADD, pin pe versiune
- Fixerele MEDIUM: HEALTHCHECK, exec form pentru CMD
- *Tabel 4.2 — fixere și regula CIS corespunzătoare*

## 4.3. Remediere pentru docker-compose

- Abordare AST-based cu ruamel.yaml — argument pentru păstrarea comentariilor și a ordinii cheilor
- Fixere implementate: eliminarea `privileged`, eliminarea namespace-urilor host, injectare `no-new-privileges`, înlocuire `cap_add: ALL` cu `cap_drop: ALL`, activare `read_only` cu `tmpfs`, limite de resurse

## 4.4. Mecanismul de preview și diff

- Endpoint cu mod preview vs apply
- Diff unified afișat în UI cu evidențiere

## 4.5. Integrare cu interfața

- Panou unic pentru ambele tipuri de fișiere
- Dispatch pe baza câmpului `kind`

---

# Capitolul 5 — Interfața, Evaluarea și Aderarea la DevSecOps (7-9 pagini)

## 5.1. Zona unificată de upload

- Două etape: STEP 1 (adăugare inputuri), STEP 2 (selectare scanere)
- Suport simultan pentru Dockerfile, docker-compose, tarball și referință de registru
- *Figura 5.1 — captura UI cu STEP 1 / STEP 2*

## 5.2. Matricea de aplicabilitate vizuală

- Grey-out automat cu motiv în tooltip
- Stare distinctă "redundant"
- *Figura 5.2 — capturi pentru 4 stări tipice ale inputului*

## 5.3. Panoul de rezultate

- Verdict global cu cod-culoare
- Categories breakdown
- Console live pentru evenimentele SSE
- Buton SBOM cu count pill
- Buton Report (export `.txt`)

## 5.4. Istoricul scanărilor cu localStorage

- Toate scanurile persistate în browser
- Reîncărcare prin click pe item de istoric
- Argument GDPR

## 5.5. Evaluare empirică

- Set de evaluare: 30-50 Dockerfile-uri reale, stratificat (oficial, Bitnami, GitHub popular, known-bad)
- Studii de caz cu iteration ladders: Dockerfile v1 → v6, compose v1 → v4
- *Tabel 5.1 — distribuția setului de evaluare*
- *Tabel 5.2 — verdictele intermediare la fiecare iterație*

## 5.6. Aderarea la Ghidul DevSecOps

- Mapare punct-cu-punct ghid vs implementare
- Deviația deliberată: politica non-gating pentru CVE — argumentare consolidată
- *Tabel 5.3 — mapare DevSecOps Implementation Guide vs aplicație*

## 5.7. Modulul auxiliar pentru CI/CD

- Pachet Python `licenta-cicd` separat
- CLI scriptabil pentru integrare în pipeline batch
- Exemplu workflow GitHub Actions
- *Figura 5.3 — captura unei runări CI cu sumar în PR*

---

# Concluzii (2 pagini)

## Sumarizarea contribuției personale

1. **Matricea de aplicabilitate** ca mecanism declarativ cu trei stări (aplicabil, neaplicabil, redundant).
2. **Motorul de remediere bi-modal** — text-based pentru Dockerfile, AST-based pentru compose.
3. **Politica non-gating pentru CVE** — rafinare argumentată a regulii fail-fast DevSecOps.
4. **Implementare proprie CIS Docker Benchmark Advisor** cu scoping pe stadiul final al multi-stage builds.
5. **Integrare SBOM CycloneDX** ca artefact distinct.
6. **Modulul auxiliar `licenta-cicd`** pentru integrare CI/CD batch.

## Direcții viitoare

- Integrare SAST (Semgrep) pentru cod aplicație
- Build în-process prin Buildah rootless
- Suport pentru manifeste Kubernetes
- Diff SBOM între versiuni pentru detectarea regresiilor
- Dashboard de agregare DefectDojo-style

---

# Bibliografie

[1] Center for Internet Security, *CIS Docker Benchmark v1.7.0*, 2024.

[2] NIST, *Special Publication 800-190: Application Container Security Guide*, 2017.

[3] Open Container Initiative, *OCI Image Format Specification v1.1*, 2024.

[4] OWASP Foundation, *CycloneDX Specification v1.5*, 2024.

[5] US White House, *Executive Order 14028 — Improving the Nation's Cybersecurity*, mai 2021.

[6] Parlamentul European, *Regulation (EU) 2024/2847 — Cyber Resilience Act*, 2024.

[7] Shu, R., Gu, X., Enck, W., *A Study of Security Vulnerabilities on Docker Hub*, în ACM CODASPY, 2017.

[8] Wei, S. et al., *A Survey on Docker Container Vulnerability Detection*, în IEEE Access, vol. 11, 2023.

[9] Cybersecurity and Infrastructure Security Agency, *Log4Shell Response Report*, 2022.

[10] Aqua Security, *Trivy Documentation*, https://aquasecurity.github.io/trivy.

[11] Hadolint contributors, *Hadolint Rules Reference*, https://github.com/hadolint/hadolint.

[12] Google Open Source, *OSV.dev — Distributed Vulnerability Database*, https://osv.dev.

[13] Docker Inc., *Dockerfile Reference*, https://docs.docker.com/reference/dockerfile/.

[14] OWASP Foundation, *Container Security Cheat Sheet*, 2024.

---

# Anexe

**Anexa A** — Iteration ladders complete (Dockerfile v1-v6, compose v1-v4)
**Anexa B** — Capturi de ecran ale aplicației
**Anexa C** — Listing teste pytest
**Anexa D** — Exemplu SBOM CycloneDX (truncat)
**Anexa E** — Workflow GitHub Actions pentru `licenta-cicd`
