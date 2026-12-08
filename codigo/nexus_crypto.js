// ============================================================
// NEXUS - biblioteca de criptografia (cole em UM evento JavaScript da cena Intro)
// Define gdjs.nexus com todas as funcoes usadas pelo jogo.
// ============================================================
gdjs.nexus = {
  // ---- Dados dos puzzles (ja validados) ----
  FP_ALVO: "C73A",              // impressao digital da chave HELI
  XOR_HEX: "07 15 09 07",            // "OPEN" XOR "HELI"
  RSA_N: 3233, RSA_E: 17,            // p=53, q=61, d=2753
  OTP_CHAVE: "14032019",
  LOG_ENC: [
    3123, 2680, 669, 921, 3000, 1486, 1307, 1877, 3123, 46, 1086, 921, 2718, 2933, 325, 1421,
    524, 3000, 1307, 2310, 180, 3165, 2825, 1577, 1853, 368, 501, 921, 2310, 28, 1853, 119,
    2933, 669, 28, 921, 669, 2680, 2310, 1877, 1853, 2933, 28, 2718, 325, 1307, 1853, 1859,
    2159, 1345, 1307, 501, 180, 1307, 1853, 1877, 2718, 28, 669, 1759, 1307, 28, 1307, 589,
    2933, 46, 325, 1345, 2933, 641, 1877, 1345, 1307, 2680, 2310, 2906, 180, 1906, 2933, 2726,
    325, 46, 2680, 3000, 180, 641, 1486, 1877, 3165, 28, 1992, 1759, 3165, 28, 99, 3199,
    2680, 1486, 1486, 1906, 624, 1992, 604, 1345, 1759, 1486, 1992, 2718, 641, 1307, 1853, 3165,
    1853, 28, 3165, 1759, 3165, 1486, 2159, 589, 524, 46, 325, 1859, 2159, 28, 1307, 2910,
    325, 538, 1992, 99, 2718, 641, 325, 3199, 325, 46, 1307, 921, 28, 1859, 1877, 1877,
    28, 2680, 1859, 921, 325, 2790, 1853, 604, 325, 2910, 2310, 1906, 624, 1992, 604, 1345,
    1759, 1486, 1992, 1759, 1859, 2790, 3000, 1345, 1906, 46, 2790, 921, 1859, 1859, 2933, 99,
    2680, 3123, 2790, 921, 1307, 28, 3165, 1345, 2680, 3123, 2790, 921, 1859, 2790, 2680, 1877,
    1853, 2159, 2790, 2310, 641, 1859, 1853, 1345, 1853, 2310, 2310, 3000, 180, 641, 2933, 604,
    2159, 1345, 1859, 1345, 597, 2310, 501, 3199, 325, 604, 2159, 1759, 180, 1486, 1307, 119,
    325, 604, 2159, 2726, 1486, 2790, 1759, 1877, 2933, 46, 325, 1859, 597, 1992, 2718, 1421,
    325, 2159, 2790, 2310, 641, 1759, 524, 3199, 2718, 2680, 1859, 921, 1345, 1307, 1759, 3165,
    1853, 2718, 28, 1906, 1307, 1307, 501
  ],

  // ---- Utilidades ----
  limpa: function (s) { return String(s === undefined || s === null ? "" : s); },

  caesar: function (texto, desloc) {
    desloc = ((Number(desloc) % 26) + 26) % 26;
    return this.limpa(texto).replace(/[A-Za-z]/g, function (ch) {
      var base = ch <= "Z" ? 65 : 97;
      return String.fromCharCode(((ch.charCodeAt(0) - base + desloc) % 26) + base);
    });
  },

  base64: function (texto) {
    try { return atob(this.limpa(texto).trim()); }
    catch (e) { return "[ERRO: Base64 invalido]"; }
  },

  hex: function (texto) {
    var h = this.limpa(texto).replace(/[^0-9A-Fa-f]/g, "");
    if (h.length === 0 || h.length % 2 !== 0) return "[ERRO: hex invalido]";
    var out = "";
    for (var i = 0; i < h.length; i += 2) out += String.fromCharCode(parseInt(h.substr(i, 2), 16));
    return out;
  },

  // Impressao digital simples da chave (4 digitos hex)
  fingerprint: function (chave) {
    var s = this.limpa(chave).toUpperCase(), h = 0;
    for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) % 65536;
    var r = h.toString(16).toUpperCase();
    while (r.length < 4) r = "0" + r;
    return r;
  },

  xor: function (hexTexto, chave) {
    var h = this.limpa(hexTexto).replace(/[^0-9A-Fa-f]/g, "");
    var k = this.limpa(chave);
    if (k.length === 0) return "";
    var out = "";
    for (var i = 0; i < h.length; i += 2) {
      var b = parseInt(h.substr(i, 2), 16);
      out += String.fromCharCode(b ^ k.charCodeAt((i / 2) % k.length));
    }
    return out;
  },

  // Decifrador generico das fases 1 e 2
  decifrar: function (modo, entrada, chave) {
    if (modo === "cesar") return this.caesar(entrada, -Number(chave)); // desloca para tras (decifra)
    if (modo === "base64") return this.base64(entrada);
    if (modo === "hex") return this.hex(entrada);
    if (modo === "xor") return this.xor(entrada, String(chave).toUpperCase());
    return "";
  },

  // ---- Fase 3: RSA + cifra didatica de chave repetida (nao e one-time pad) ----
  modPow: function (b, e, m) {
    var r = 1; b = b % m;
    while (e > 0) { if (e & 1) r = (r * b) % m; b = (b * b) % m; e = e >> 1; }
    return r;
  },

  // Retorna d se p*q == n e os primos forem validos; senao -1
  rsaPrivada: function (p, q) {
    p = Math.floor(Number(p)); q = Math.floor(Number(q));
    if (!(p > 1 && q > 1) || p * q !== this.RSA_N) return -1;
    var phi = (p - 1) * (q - 1);
    for (var d = 2; d < phi; d++) if ((d * this.RSA_E) % phi === 1) return d;
    return -1;
  },

  // Etapa 1: RSA. Devolve o texto cifrado pela etapa de chave numerica repetida.
  rsaDecifrar: function (d) {
    var out = "";
    for (var i = 0; i < this.LOG_ENC.length; i++)
      out += String.fromCharCode(this.modPow(this.LOG_ENC[i], d, this.RSA_N));
    return out;
  },

  // Etapa 2: cifra didatica que repete digitos numericos; um OTP verdadeiro nao reutiliza a chave.
  otp: function (texto, chave) {
    var k = this.limpa(chave).replace(/[^0-9]/g, "");
    if (k.length === 0) return texto;
    var out = "";
    for (var i = 0; i < texto.length; i++)
      out += String.fromCharCode(texto.charCodeAt(i) - parseInt(k[i % k.length], 10));
    return out;
  }
};


