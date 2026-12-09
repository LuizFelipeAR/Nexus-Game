// ============================================================
// NEXUS - extras didaticos v2 (Fases 1, 2 e 3)
// Cole em um SEGUNDO evento JavaScript da Intro, logo DEPOIS do evento
// que tem nexus_crypto.js. Se voce ja colou a versao antiga, APAGUE o
// conteudo dela e cole este arquivo inteiro no lugar.
// ============================================================
if (!gdjs.nexus || gdjs.nexus.extra2) return;
gdjs.nexus.extra2 = true;
Object.assign(gdjs.nexus, {
  ALFA: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  FP_ALVO: "ACA7",                       // checksum novo da chave HELI

  // ---------- util ----------
  bin8: function (n) { var s = (n & 255).toString(2); while (s.length < 8) s = "0" + s; return s; },
  soDigitos: function (s) { return this.limpa(s).replace(/[^0-9]/g, ""); },

  // ---------- FASE 1 ----------
  roda: function (k) {
    k = ((Number(k) % 26) + 26) % 26;
    var A = this.ALFA;
    var baixo = k === 0 ? A : A.slice(26 - k) + A.slice(0, 26 - k);
    return "CIFRADA: " + A.split("").join(" ") + "\nCLARA:   " + baixo.split("").join(" ");
  },
  forcaBruta: function (texto) {
    var out = [];
    for (var k = 1; k <= 25; k++) out.push((k < 10 ? "0" : "") + k + ": " + this.caesar(this.limpa(texto), -k));
    return out.join("\n");
  },
  hexPassos: function (texto) {
    var h = this.limpa(texto).replace(/[^0-9A-Fa-f]/g, "");
    if (h.length === 0 || h.length % 2 !== 0) return "(escreva pares de digitos: 0-9 e A-F)";
    var out = [];
    for (var i = 0; i < h.length; i += 2) {
      var n = parseInt(h.substr(i, 2), 16);
      out.push(h.substr(i, 2).toUpperCase() + " -> " + n + " -> " + String.fromCharCode(n));
    }
    return out.join("\n");
  },
  senhaFase1: function (s) {
    return this.limpa(s).trim().toLowerCase().replace(/\s+/g, "") === "nexusaurora";
  },

  // ---------- FASE 2 ----------
  // Checksum didatico (FNV-1a reduzido a 16 bits): mudar 1 letra muda tudo
  fingerprint: function (chave) {
    var s = this.limpa(chave).toUpperCase(), h = 0x811C9DC5;
    for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619) >>> 0; }
    var r = ((h ^ (h >>> 16)) & 0xFFFF).toString(16).toUpperCase();
    while (r.length < 4) r = "0" + r;
    return r;
  },
  // Tabela de bits do XOR (primeiros 'max' bytes)
  xorTabela: function (hexTexto, chave, max) {
    var h = this.limpa(hexTexto).replace(/[^0-9A-Fa-f]/g, "");
    var k = this.limpa(chave).toUpperCase();
    if (k.length === 0) return "(digite a chave para ver os bits)";
    var out = ["BYTE      CHAVE      XOR        LETRA   XOR DE NOVO"];
    for (var i = 0; i < h.length && i / 2 < (max || 4); i += 2) {
      var b = parseInt(h.substr(i, 2), 16), kc = k.charCodeAt((i / 2) % k.length), r = b ^ kc;
      out.push(this.bin8(b) + "  " + this.bin8(kc) + "(" + k[(i / 2) % k.length] + ")  " + this.bin8(r) +
        "   " + (r >= 32 && r < 127 ? String.fromCharCode(r) : "?") + "       " + this.bin8(r ^ kc));
    }
    out.push("");
    out.push("XOR: 1 se os bits forem DIFERENTES, 0 se iguais.");
    out.push("Ultima coluna = BYTE original: (A XOR K) XOR K = A");
    return out.join("\n");
  },
  // Forca bruta de chave de 1 letra (A-Z)
  xorForca: function (hexTexto) {
    var out = [];
    for (var c = 65; c <= 90; c++) out.push(String.fromCharCode(c) + ": " + this.xor(hexTexto, String.fromCharCode(c)));
    return out.join("\n");
  },

  // ---------- FASE 3 ----------
  divTeste: function (n, x) {
    x = Math.floor(Number(x));
    if (!(x >= 2)) return "escolha x >= 2";
    var q = Math.floor(n / x), r = n % x;
    return n + " / " + x + " = " + q + " resto " + r + (r === 0 ? "   <-- " + x + " e FATOR de " + n : "");
  },
  fatores: function (n, max) {
    var out = [];
    for (var x = 2; x * x <= n && x <= (max || 100); x++) if (n % x === 0) out.push(x + " x " + (n / x) + " = " + n);
    return out.length ? "PARES DE FATORES:\n" + out.join("\n") : "Nenhum fator ate " + (max || 100) + ".";
  },
  rsaD: function (p, q, e, n) {
    p = Math.floor(Number(p)); q = Math.floor(Number(q));
    if (!(p > 1 && q > 1) || p * q !== n) return -1;
    var phi = (p - 1) * (q - 1);
    for (var d = 2; d < phi; d++) if ((d * e) % phi === 1) return d;
    return -1;
  },
  // Mostra a conta de UM bloco: m = c^d mod n
  rsaBloco: function (c, d, n) {
    var m = this.modPow(c, d, n);
    var ch = m >= 32 && m < 127 ? " = '" + String.fromCharCode(m) + "'" : "";
    return "m = c^d mod n = " + c + "^" + d + " mod " + n + " = " + m + ch;
  },
  // Tabela da cifra de chave repetida (so 'qtd' primeiros caracteres)
  otpTabela: function (texto, chave, qtd) {
    var k = this.soDigitos(chave);
    if (!k.length) return "";
    var out = ["CODIGO  - DIGITO = NOVO   LETRA"];
    for (var i = 0; i < Math.min(qtd || 3, texto.length); i++) {
      var c = texto.charCodeAt(i), dg = parseInt(k[i % k.length], 10), r = c - dg;
      out.push(c + "   - " + dg + "      = " + r + "     " + String.fromCharCode(r));
    }
    return out.join("\n");
  },
  otpOk: function (chave) { return this.soDigitos(chave) === this.OTP_CHAVE; }
});
