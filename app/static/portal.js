/* Lógica cliente del portal (compatible con CSP estricta script-src 'self'). */
(() => {
  "use strict";

  // Registro PWA Service Worker
  if ("serviceWorker" in navigator) {
    window.addEventListener("load", () => {
      navigator.serviceWorker.register("/sw.js").catch(() => {});
    });
  }

  // Marcar enlace activo en navegación superior y barra móvil
  const path = window.location.pathname;
  document.querySelectorAll("[data-ruta]").forEach((el) => {
    const r = el.getAttribute("data-ruta");
    if ((r === "/" && path === "/") || (r !== "/" && path.startsWith(r))) {
      el.classList.add("activo");
      el.setAttribute("aria-current", "page");
    }
  });

  // Botón imprimir / guardar PDF
  const btnPrint = document.getElementById("btn-imprimir");
  if (btnPrint) btnPrint.addEventListener("click", () => window.print());

  // Botones de ejemplo rápido en Autoauditoría
  document.querySelectorAll("[data-ejemplo-input]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = document.getElementById(btn.dataset.ejemploInput);
      if (!target) return;
      target.value = btn.dataset.ejemploValor || "";
      target.focus();
      if (btn.dataset.ejemploInput === "hdr-input") {
        const chk = document.getElementById("hdr-auth");
        if (chk) chk.checked = true;
      }
    });
  });

  // Pestañas interactivas (Temas en Portada y Bloques en Autoauditoría)
  document.querySelectorAll("[data-tab-grupo]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const grupo = btn.dataset.tabGrupo;
      const destino = btn.dataset.tabDestino;
      document.querySelectorAll(`[data-tab-grupo="${grupo}"]`).forEach((b) => {
        const activa = b === btn;
        b.classList.toggle("tab--activa", activa);
        b.setAttribute("aria-selected", activa ? "true" : "false");
      });
      if (grupo === "audit") {
        document.querySelectorAll("[data-audit-grupo]").forEach((sec) => {
          sec.classList.toggle("oculto", destino !== "sec-todas" && sec.dataset.auditGrupo !== destino);
        });
      } else {
        document.querySelectorAll(`[data-tab-panel="${grupo}"]`).forEach((p) => {
          p.classList.toggle("oculto", p.id !== destino);
        });
      }
    });
  });

  // Carruseles / Slices horizontales (flechas + puntos + scroll-snap táctil)
  function initSlider(id) {
    const track = document.getElementById(id);
    if (!track) return;
    const slides = Array.from(track.children);
    if (!slides.length) return;
    const dotsWrap = document.querySelector(`[data-slider-dots="${id}"]`);
    const prevBtn = document.querySelector(`[data-slider-prev="${id}"]`);
    const nextBtn = document.querySelector(`[data-slider-next="${id}"]`);

    const stepWidth = () => (slides[0].getBoundingClientRect().width || track.clientWidth) + 16;

    if (prevBtn) prevBtn.addEventListener("click", () => track.scrollBy({ left: -stepWidth(), behavior: "smooth" }));
    if (nextBtn) nextBtn.addEventListener("click", () => track.scrollBy({ left: stepWidth(), behavior: "smooth" }));

    if (dotsWrap) {
      slides.forEach((_, idx) => {
        const dot = document.createElement("button");
        dot.type = "button";
        dot.className = "slider-dot" + (idx === 0 ? " slider-dot--activo" : "");
        dot.setAttribute("aria-label", `Ir a destacada ${idx + 1}`);
        dot.addEventListener("click", () => {
          track.scrollTo({ left: idx * track.clientWidth, behavior: "smooth" });
        });
        dotsWrap.appendChild(dot);
      });
      const dots = Array.from(dotsWrap.children);
      track.addEventListener("scroll", () => {
        const idx = Math.min(slides.length - 1, Math.round(track.scrollLeft / Math.max(1, track.clientWidth)));
        dots.forEach((d, i) => d.classList.toggle("slider-dot--activo", i === idx));
      }, { passive: true });
    }
  }
  initSlider("hero-slider");
  initSlider("brechas-slider");

  async function sha1Hex(texto) {
    const bytes = new TextEncoder().encode(texto);
    const hash = await crypto.subtle.digest("SHA-1", bytes);
    return Array.from(new Uint8Array(hash))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("")
      .toUpperCase();
  }

  function esc(s) {
    const div = document.createElement("div");
    div.textContent = String(s ?? "");
    return div.innerHTML;
  }

  // 1. Verificador de contraseñas filtradas (k-anonymity HIBP)
  const formPw = document.getElementById("form-pwned");
  if (formPw) {
    formPw.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const input = document.getElementById("pw-input");
      const out = document.getElementById("pw-result");
      const pw = input.value;
      if (!pw) return;
      out.className = "aviso";
      out.textContent = "Calculando hash local y consultando prefijo anónimo…";
      try {
        const digest = await sha1Hex(pw);
        const prefix = digest.slice(0, 5);
        const suffix = digest.slice(5);
        const r = await fetch(`/api/autoauditoria/password-range/${prefix}`);
        if (!r.ok) throw new Error("No se pudo consultar el servicio de brechas.");
        const text = await r.text();
        let count = 0;
        for (const line of text.split(/\r?\n/)) {
          const [suf, cnt] = line.split(":");
          if (suf && suf.trim().toUpperCase() === suffix) {
            count = parseInt(cnt, 10) || 0;
            break;
          }
        }
        input.value = "";
        if (count > 0) {
          out.className = "aviso aviso--peligro";
          out.innerHTML =
            `<strong>Contraseña expuesta (${count.toLocaleString("es-ES")} apariciones en filtraciones).</strong> ` +
            `No la uses en ningún servicio. Cambiala hoy por una clave larga y única usando un gestor de contraseñas y activá 2FA.`;
        } else {
          out.className = "aviso aviso--ok";
          out.innerHTML =
            "<strong>No apareció en las filtraciones públicas indexadas.</strong> " +
            "Recordá usar contraseñas largas (14+ caracteres), únicas por sitio y activar verificación en dos pasos.";
        }
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message || "Error consultando brechas.";
      }
    });
  }

  // 2. Comprobador de exposición de dominio / organización (HIBP + Deep Web)
  const formExp = document.getElementById("form-exposicion");
  if (formExp) {
    formExp.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const q = document.getElementById("exp-input").value.trim();
      const out = document.getElementById("exp-result");
      if (q.length < 2) return;
      out.className = "aviso";
      out.textContent = "Buscando en brechas confirmadas y monitor Deep Web…";
      try {
        const r = await fetch(`/api/autoauditoria/exposicion?q=${encodeURIComponent(q)}`);
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "Error en la búsqueda");
        const total = (data.hibp?.length || 0) + (data.deepweb?.length || 0);
        if (total === 0) {
          out.className = "aviso aviso--ok";
          out.innerHTML =
            `<strong>Sin coincidencias registradas para «${esc(q)}»</strong> en el catálogo HIBP y menciones recientes de ransomware indexadas en este portal.`;
          return;
        }
        let html = `<strong>Se encontraron ${total} coincidencia(s) para «${esc(q)}»:</strong>`;
        if (data.hibp.length) {
          html += "<h4>Brechas de datos confirmadas (HIBP)</h4><ul>";
          for (const b of data.hibp) {
            html += `<li><a href="/alertas/${encodeURIComponent(b.id_evento)}">${esc(b.titulo)}</a> (${esc(b.fecha_deteccion)})</li>`;
          }
          html += "</ul>";
        }
        if (data.deepweb.length) {
          html += "<h4>Menciones en sitios de extorsión / Deep Web (Ransomware.live)</h4><ul>";
          for (const d of data.deepweb) {
            html += `<li><strong>${esc(d.victima)}</strong> — grupo <code>${esc(d.grupo)}</code> (${esc(d.fecha_ataque)}${d.pais ? ", " + esc(d.pais) : ""}) · <a href="${esc(d.url_referencia)}" rel="noopener noreferrer">Referencia</a></li>`;
          }
          html += "</ul><p class='meta'>Nota: los reclamos de grupos ransomware son reportes CTI y requieren verificación directa.</p>";
        }
        out.className = "aviso aviso--peligro";
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 3. Inspector pasivo de cabeceras HTTP/TLS (OWASP)
  const formHdr = document.getElementById("form-cabeceras");
  if (formHdr) {
    formHdr.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const url = document.getElementById("hdr-input").value.trim();
      const autorizado = document.getElementById("hdr-auth").checked;
      const out = document.getElementById("hdr-result");
      out.className = "aviso";
      out.textContent = "Consultando cabeceras HTTPS de forma pasiva…";
      try {
        const r = await fetch("/api/autoauditoria/cabeceras", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url, autorizado }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo revisar el dominio.");
        const cls = data.puntaje >= 80 ? "aviso aviso--ok" : data.puntaje >= 50 ? "aviso aviso--importante" : "aviso aviso--peligro";
        let html = `<strong>Nota ${esc(data.nota)} (${data.puntaje}/100)</strong> en <code>${esc(data.url)}</code> (HTTP ${data.status_code})<ul>`;
        for (const c of data.cabeceras) {
          html += `<li><strong>${c.presente ? "✓" : "✗"} ${esc(c.cabecera)}:</strong> ${
            c.presente ? `<code>${esc(c.valor)}</code>` : esc(c.recomendacion)
          }</li>`;
        }
        html += `</ul><p class="meta">Fuente: ${esc(data.fuente)}</p>`;
        out.className = cls;
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 4. Revisor pasivo de correo (SPF y DMARC vía DoH)
  const formMail = document.getElementById("form-correo");
  if (formMail) {
    formMail.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const dominio = document.getElementById("mail-input").value.trim();
      const out = document.getElementById("mail-result");
      out.className = "aviso";
      out.textContent = "Consultando registros SPF y DMARC vía DNS-over-HTTPS…";
      try {
        const r = await fetch(`/api/autoauditoria/correo-dominio?dominio=${encodeURIComponent(dominio)}`);
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo consultar el dominio.");
        const cls = data.puntaje >= 80 ? "aviso aviso--ok" : data.puntaje >= 50 ? "aviso aviso--importante" : "aviso aviso--peligro";
        out.className = cls;
        out.innerHTML =
          `<strong>Nota ${esc(data.nota)} (${data.puntaje}/100) para <code>${esc(data.dominio)}</code></strong><ul>` +
          `<li><strong>SPF (${esc(data.spf.estado)}):</strong> ${esc(data.spf.recomendacion)}` +
          (data.spf.registro ? `<br><code>${esc(data.spf.registro)}</code>` : "") + `</li>` +
          `<li><strong>DMARC (${esc(data.dmarc.estado)}):</strong> ${esc(data.dmarc.recomendacion)}` +
          (data.dmarc.registro ? `<br><code>${esc(data.dmarc.registro)}</code>` : "") + `</li>` +
          `</ul><p class="meta">Fuente: ${esc(data.fuente)}</p>`;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 5. Auditoría de dependencias en vivo (OSV.dev)
  const formDeps = document.getElementById("form-deps");
  if (formDeps) {
    formDeps.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const formato = document.getElementById("deps-formato").value;
      const contenido = document.getElementById("deps-contenido").value;
      const out = document.getElementById("deps-result");
      out.className = "aviso";
      out.textContent = "Consultando base abierta OSV.dev…";
      try {
        const r = await fetch("/api/autoauditoria/dependencias", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ formato, contenido }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo analizar el archivo.");
        if (data.analizados === 0) {
          out.className = "aviso aviso--importante";
          out.textContent = data.nota || "No se detectaron paquetes con versión exacta.";
          return;
        }
        if (!data.vulnerables.length) {
          out.className = "aviso aviso--ok";
          out.innerHTML = `<strong>Sin vulnerabilidades conocidas</strong> en los ${data.analizados} paquete(s) analizados contra OSV.dev.`;
          return;
        }
        let html = `<strong>${data.vulnerables.length} de ${data.analizados} paquete(s) presentan vulnerabilidades conocidas:</strong><ul>`;
        for (const v of data.vulnerables) {
          html += `<li><code>${esc(v.ecosystem)}/${esc(v.name)}@${esc(v.version)}</code> — ${v.cantidad} aviso(s): ` +
            `${v.ids.map((id) => `<span class="mono">${esc(id)}</span>`).join(", ")} · ` +
            `<a href="${esc(v.url_osv)}" rel="noopener noreferrer">Ver en OSV.dev</a></li>`;
        }
        html += "</ul>";
        out.className = "aviso aviso--peligro";
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 6. Generador local de frases de paso (crypto.getRandomValues)
  const btnGen = document.getElementById("btn-generar-clave");
  if (btnGen) {
    const DICC = [
      "arbol", "brisa", "campo", "dado", "esfera", "faro", "grano", "hoja", "isla", "jardin",
      "kilo", "lago", "monte", "nube", "olivo", "piedra", "queso", "rio", "selva", "tierra",
      "uva", "valle", "yate", "zorro", "arena", "barco", "cielo", "duna", "estrella", "fuego",
      "globo", "hielo", "invierno", "jazmin", "lince", "marea", "norte", "ocaso", "puente", "roca",
      "sendero", "trigo", "viento", "cobre", "pluma", "torre", "farol", "cometa", "bosque", "coral",
      "acero", "bruma", "canto", "delta", "eco", "flauta", "gema", "horno", "iman", "junco",
      "lupa", "mapa", "nido", "onda", "perla", "rueda", "sello", "timon", "vela", "zapato",
    ];
    btnGen.addEventListener("click", () => {
      const n = parseInt(document.getElementById("gen-palabras").value, 10) || 5;
      const buf = new Uint32Array(n + 1);
      crypto.getRandomValues(buf);
      const palabras = [];
      for (let i = 0; i < n; i++) palabras.push(DICC[buf[i] % DICC.length]);
      const num = 10 + (buf[n] % 90);
      const frase = `${palabras.join("-")}-${num}`;
      const out = document.getElementById("gen-result");
      out.className = "aviso aviso--ok";
      out.innerHTML = `<strong>Frase generada localmente:</strong><br><code class="clave-gen">${esc(frase)}</code><br><span class="meta">Guardala en un gestor de contraseñas. Nunca se envía al servidor.</span>`;
    });
  }

  // 7. Autoevaluación de higiene digital (Personal / PyME)
  const formEval = document.getElementById("form-higiene");
  if (formEval) {
    formEval.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const preguntas = formEval.querySelectorAll("fieldset[data-tip]");
      let puntos = 0;
      const max = preguntas.length * 2;
      const pendientes = [];
      preguntas.forEach((fs) => {
        const sel = fs.querySelector("input[type=radio]:checked");
        const val = sel ? parseInt(sel.value, 10) : 0;
        puntos += val;
        if (val < 2) pendientes.push(fs.dataset.tip);
      });
      const pct = Math.round((puntos / max) * 100);
      const out = document.getElementById("higiene-result");
      let nivel = "Riesgo alto — conviene actuar esta semana";
      let cls = "aviso aviso--peligro";
      if (pct >= 80) {
        nivel = "Buena madurez — mantené los hábitos";
        cls = "aviso aviso--ok";
      } else if (pct >= 50) {
        nivel = "Nivel intermedio — hay mejoras rápidas clave";
        cls = "aviso aviso--importante";
      }
      let html = `<strong>Puntaje: ${pct}% (${nivel})</strong>`;
      if (pendientes.length) {
        html += "<p>Plan de acción priorizado:</p><ol>" +
          pendientes.map((t) => `<li>${esc(t)}</li>`).join("") + "</ol>";
      } else {
        html += "<p>Cumplís con todas las prácticas esenciales. Revisá las alertas críticas semanalmente.</p>";
      }
      out.className = cls;
      out.innerHTML = html;
    });
  }

  // 8. Mini-test de concientización (phishing / estafas)
  const formQuiz = document.getElementById("form-phishing");
  if (formQuiz) {
    formQuiz.addEventListener("submit", (ev) => {
      ev.preventDefault();
      const items = formQuiz.querySelectorAll("fieldset[data-correcta]");
      let aciertos = 0;
      let feedback = "<ol>";
      items.forEach((fs) => {
        const sel = fs.querySelector("input[type=radio]:checked");
        const ok = sel && sel.value === fs.dataset.correcta;
        if (ok) aciertos++;
        feedback += `<li><strong>${ok ? "Correcto" : "Ojo"}:</strong> ${esc(fs.dataset.explicacion)}</li>`;
      });
      feedback += "</ol>";
      const out = document.getElementById("phishing-result");
      out.className = aciertos >= 4 ? "aviso aviso--ok" : "aviso aviso--importante";
      out.innerHTML = `<strong>Resultado: ${aciertos} de ${items.length} aciertos.</strong>${feedback}`;
    });
  }

  // 9. Verificador de CVE en vivo (Vulnerability-Lookup + KEV)
  const formCve = document.getElementById("form-cve");
  if (formCve) {
    formCve.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const cve = document.getElementById("cve-input").value.trim().toUpperCase();
      const out = document.getElementById("cve-result");
      out.className = "aviso";
      out.textContent = `Consultando ${cve} en base local y CIRCL Vulnerability-Lookup…`;
      try {
        const r = await fetch(`/api/v1/cve/${encodeURIComponent(cve)}`);
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "CVE inválido.");
        let html = `<strong>${esc(data.cve)}</strong> `;
        if (data.en_portal && data.local) {
          out.className = "aviso aviso--peligro";
          html += `<span class="etiqueta etiqueta--${esc(data.local.nivel.toLowerCase())}">${esc(data.local.nivel)}</span>`;
          html += `<p><a href="/alertas/${encodeURIComponent(data.local.id_evento)}">${esc(data.local.titulo)}</a></p>`;
          html += `<p class="meta">Origen: ${esc(data.local.origen.toUpperCase())}` +
            (data.local.cvss != null ? ` · CVSS ${data.local.cvss}` : "") +
            (data.local.epss != null ? ` · EPSS ${(data.local.epss * 100).toFixed(1)} %` : "") + `</p>`;
        } else {
          out.className = "aviso aviso--ok";
          html += `<span class="chip">No figura en explotación activa KEV</span>`;
        }
        if (data.vulnerability_lookup?.descripcion) {
          html += `<p>${esc(data.vulnerability_lookup.descripcion)}</p>`;
        }
        html += `<p class="meta"><a href="${esc(data.enlaces.vulnerability_lookup)}" rel="noopener noreferrer">Abrir en Vulnerability-Lookup</a> · ` +
          `<a href="${esc(data.enlaces.nvd)}" rel="noopener noreferrer">Abrir en NVD</a> · <a href="/api/v1/stix">STIX 2.1</a></p>`;
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 10. Verificador Blue Team anti-ingeniería inversa IA (qybaihe/bla)
  const formHard = document.getElementById("form-hardening");
  if (formHard) {
    formHard.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const tipo = document.getElementById("hard-tipo").value;
      const contenido = document.getElementById("hard-contenido").value;
      const out = document.getElementById("hard-result");
      out.className = "aviso";
      out.textContent = "Evaluando controles de endurecimiento Blue Team…";
      try {
        const r = await fetch("/api/v1/verificar/hardening", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ tipo, contenido }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo evaluar el archivo.");
        out.className = data.puntaje >= 80 ? "aviso aviso--ok" : data.puntaje >= 50 ? "aviso aviso--importante" : "aviso aviso--peligro";
        let html = `<strong>Puntaje Blue Team: ${data.puntaje}/100 (${data.aprobados}/${data.total_controles} controles aprobados)</strong><ul>`;
        for (const c of data.controles) {
          html += `<li><strong>${c.ok ? "✓" : "✗"} ${esc(c.control)}:</strong> ${c.ok ? "Correcto" : esc(c.recomendacion)}</li>`;
        }
        html += `</ul><p class="meta">${esc(data.referencia)}</p>`;
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 11. Auditor estático de código y secretos
  const formCod = document.getElementById("form-codigo");
  if (formCod) {
    formCod.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const archivo = document.getElementById("cod-archivo").value.trim() || "snippet.txt";
      const codigo = document.getElementById("cod-texto").value;
      const out = document.getElementById("cod-result");
      out.className = "aviso";
      out.textContent = "Ejecutando reglas estáticas defensivas…";
      try {
        const r = await fetch("/api/v1/verificar/codigo", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ archivo, codigo }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo auditar el código.");
        if (!data.hallazgos.length) {
          out.className = "aviso aviso--ok";
          out.innerHTML = `<strong>Sin hallazgos críticos o altos</strong> en ${data.lineas_analizadas} línea(s) de <code>${esc(data.archivo)}</code> (puntaje 100/100).`;
          return;
        }
        out.className = data.puntaje >= 60 ? "aviso aviso--importante" : "aviso aviso--peligro";
        let html = `<strong>${data.total_hallazgos} hallazgo(s) en <code>${esc(data.archivo)}</code> · Puntaje ${data.puntaje}/100</strong><ul>`;
        for (const h of data.hallazgos) {
          html += `<li><strong>[${esc(h.severidad)} · ${esc(h.regla)}] Línea ${h.linea}:</strong> ${esc(h.mensaje)} <em>${esc(h.remediacion)}</em></li>`;
        }
        html += `</ul><p class="meta">${esc(data.fuente)}</p>`;
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 12. Generador de pipeline CI/CD
  const formPipe = document.getElementById("form-pipeline");
  if (formPipe) {
    formPipe.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const stack = document.getElementById("pipe-stack").value;
      const herramientas = Array.from(formPipe.querySelectorAll('input[name="pipe-herr"]:checked')).map((i) => i.value);
      const out = document.getElementById("pipe-result");
      try {
        const r = await fetch("/api/v1/verificar/pipeline", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ stack, herramientas }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo generar el pipeline.");
        out.className = "aviso aviso--ok";
        out.innerHTML = `<strong>Workflow generado (.github/workflows/verificacion-seguridad.yml):</strong><pre><code>${esc(data.yaml)}</code></pre>`;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 13. Laboratorio Sandbox ARTEX
  const formArtexLab = document.getElementById("form-artex-lab");
  if (formArtexLab) {
    formArtexLab.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const out = document.getElementById("artex-lab-result");
      try {
        const r = await fetch("/api/v1/verificar/artex-lab", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            entorno: document.getElementById("artex-entorno").value,
            objetivo_staging: document.getElementById("artex-staging").value.trim(),
            aprobacion_humana: document.getElementById("artex-hitl").checked,
            autorizado: document.getElementById("artex-auth").checked,
          }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo generar el laboratorio.");
        out.className = "aviso aviso--ok";
        out.innerHTML =
          `<strong>Laboratorio listo para <code>${esc(data.objetivo)}</code></strong>` +
          `<p><strong>Comandos Docker (local):</strong></p><pre><code>${esc(data.comandos)}</code></pre>` +
          `<p><strong>Manifiesto de alcance y frenos (artex-scope-seguro.json):</strong></p>` +
          `<pre><code>${esc(JSON.stringify(data.scope_json, null, 2))}</code></pre>` +
          `<p class="meta">${esc(data.referencia)}</p>`;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 14. Validador de reporte JSON ARTEX
  const formArtexRep = document.getElementById("form-artex-reporte");
  if (formArtexRep) {
    formArtexRep.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const out = document.getElementById("artex-rep-result");
      try {
        const r = await fetch("/api/v1/verificar/artex-reporte", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ contenido: document.getElementById("artex-json").value }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "Reporte ARTEX inválido.");
        out.className = "aviso aviso--ok";
        let html = `<strong>${data.total} hallazgo(s) normalizados (tokens/cookies redactados):</strong><ul>`;
        for (const h of data.hallazgos) {
          html += `<li><strong>[${esc(h.severidad)} · ${esc(h.cve_o_regla)}]</strong> ${esc(h.evidencia_resumida)}<br><em>Remediación:</em> ${esc(h.remediacion)}</li>`;
        }
        html += `</ul><details><summary>Ver JSON listo para DefectDojo</summary><pre><code>${esc(JSON.stringify(data.defectdojo, null, 2))}</code></pre></details>`;
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 15. Analizador de correos electrónicos sospechosos
  const btnEjCorreo = document.getElementById("btn-ejemplo-correo");
  if (btnEjCorreo) {
    btnEjCorreo.addEventListener("click", () => {
      document.getElementById("eml-from").value = "soporte@banco-seguro-alerta.xyz";
      document.getElementById("eml-subject").value = "Urgente: tu cuenta será bloqueada en 24h";
      document.getElementById("eml-body").value =
        "Estimado cliente, verifique su identidad hoy mismo en http://bit.ly/verificar-cuenta o abra factura_urgente.html.";
      document.getElementById("eml-raw").value =
        "From: Soporte Banco <soporte@banco-seguro-alerta.xyz>\n" +
        "Reply-To: cobros@otro-dominio.top\n" +
        "Authentication-Results: mx.ejemplo.es; spf=fail; dkim=fail; dmarc=fail";
    });
  }

  const formCorreoSosp = document.getElementById("form-correo-sospechoso");
  if (formCorreoSosp) {
    formCorreoSosp.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const out = document.getElementById("eml-result");
      out.className = "aviso";
      out.textContent = "Analizando cabeceras, enlaces y señales de phishing en memoria…";
      try {
        const r = await fetch("/api/v1/verificar/correo-sospechoso", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            remitente: document.getElementById("eml-from").value.trim(),
            asunto: document.getElementById("eml-subject").value.trim(),
            cuerpo: document.getElementById("eml-body").value,
            cabeceras_raw: document.getElementById("eml-raw").value,
          }),
        });
        const data = await r.json();
        if (!r.ok) throw new Error(data.detail || "No se pudo analizar el correo.");
        const cls = data.veredicto === "ALTO_RIESGO" ? "aviso aviso--peligro"
          : data.veredicto === "SOSPECHOSO" ? "aviso aviso--importante" : "aviso aviso--ok";
        out.className = cls;
        let html = `<strong>Veredicto: ${esc(data.veredicto.replace("_", " "))} (Riesgo ${data.puntaje_riesgo}/100)</strong>`;
        html += `<p>${esc(data.resumen)}</p>`;
        html += `<p class="meta">Autenticación: SPF <code>${esc(data.autenticacion.spf)}</code> · DKIM <code>${esc(data.autenticacion.dkim)}</code> · DMARC <code>${esc(data.autenticacion.dmarc)}</code></p>`;
        if (data.senales.length) {
          html += "<strong>Señales detectadas:</strong><ul>" +
            data.senales.map((s) => `<li><strong>[${esc(s.nivel)} · ${esc(s.categoria)}]</strong> ${esc(s.detalle)}</li>`).join("") +
            "</ul>";
        }
        html += "<strong>¿Qué hacer ahora?</strong><ol>" +
          data.que_hacer.map((p) => `<li>${esc(p)}</li>`).join("") + "</ol>";
        html += `<p class="meta">${esc(data.fuente)}</p>`;
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 16. Pausa ciber (rotación de chistes en portada y /chistes)
  const btnOtroChiste = document.getElementById("btn-otro-chiste");
  if (btnOtroChiste) {
    btnOtroChiste.addEventListener("click", async () => {
      const actual = btnOtroChiste.dataset.chisteId || "0";
      btnOtroChiste.disabled = true;
      try {
        const r = await fetch(`/api/v1/chiste?excluir=${encodeURIComponent(actual)}`);
        if (!r.ok) return;
        const data = await r.json();
        const txt = document.getElementById("chiste-home-texto");
        const tema = document.getElementById("chiste-tema");
        if (txt && data.texto) txt.textContent = data.texto;
        if (tema && data.tema) tema.textContent = `#${data.tema}`;
        if (data.id) btnOtroChiste.dataset.chisteId = String(data.id);
      } finally {
        btnOtroChiste.disabled = false;
      }
    });
  }

  const btnChisteAzar = document.getElementById("btn-chiste-azar");
  if (btnChisteAzar) {
    btnChisteAzar.addEventListener("click", async () => {
      const actual = btnChisteAzar.dataset.chisteId || "0";
      btnChisteAzar.disabled = true;
      try {
        const r = await fetch(`/api/v1/chiste?excluir=${encodeURIComponent(actual)}`);
        if (!r.ok) return;
        const data = await r.json();
        const box = document.getElementById("chiste-destacado");
        if (box && data.texto) {
          box.classList.remove("oculto");
          box.innerHTML = `<strong>#${esc(data.tema || "ciber")}:</strong> ${esc(data.texto)}`;
        }
        if (data.id) btnChisteAzar.dataset.chisteId = String(data.id);
      } finally {
        btnChisteAzar.disabled = false;
      }
    });
  }
})();
