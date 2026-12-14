// Tombol salin dan cetak. Tanpa inline script supaya CSP tetap ketat.
document.querySelectorAll("[data-copy]").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const target = document.querySelector(btn.dataset.copy);
    if (!target) return;
    const label = btn.querySelector("[data-copy-label]") || btn;
    const awal = label.textContent;
    try {
      await navigator.clipboard.writeText(target.textContent.trim());
      label.textContent = "Tersalin!";
    } catch {
      label.textContent = "Gagal menyalin";
    }
    setTimeout(() => (label.textContent = awal), 1600);
  });
});

document.querySelectorAll("[data-print]").forEach((btn) => {
  btn.addEventListener("click", () => window.print());
});

// Hormati pengaturan "kurangi animasi": video karakter tidak diputar otomatis
if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
  document.querySelectorAll("video[autoplay]").forEach((v) => {
    v.removeAttribute("autoplay");
    v.pause();
  });
}
