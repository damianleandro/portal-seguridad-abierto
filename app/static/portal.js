/* Lógica cliente del portal (compatible con CSP estricta script-src 'self'). */
(() => {
  "use strict";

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
            `<strong>Sin coincidencias recientes para «${esc(q)}»</strong> en las brechas HIBP y menciones de ransomware indexadas en este portal.`;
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
          html += "</ul><p class='meta'>Nota: los reclamos de grupos ransomware son reportes de inteligencia de amenazas y requieren verificación directa.</p>";
        }
        out.className = "aviso aviso--peligro";
        out.innerHTML = html;
      } catch (err) {
        out.className = "aviso aviso--importante";
        out.textContent = err.message;
      }
    });
  }

  // 3. Auditoría de dependencias en vivo (OSV.dev)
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

  // 4. Autoevaluación de higiene digital (Personal / PyME)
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

  // 5. Mini-test de concientización (phishing / estafas)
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
})();
