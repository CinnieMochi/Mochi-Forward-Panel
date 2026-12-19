(function () {
  try {
    var m = localStorage.getItem("mochi-theme");
    if (m !== "light" && m !== "dark") m = (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) ? "dark" : "light";
    document.documentElement.dataset.theme = m;
  } catch (e) {
    document.documentElement.dataset.theme = "light";
  }
})();
