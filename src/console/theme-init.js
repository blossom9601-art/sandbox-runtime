(() => {
  const stored = localStorage.getItem("sandbox-theme");
  const theme = stored === "dark" || stored === "light" ? stored : "light";
  document.documentElement.dataset.theme = theme;
  document.documentElement.style.colorScheme = theme;
  document.documentElement.dataset.density = localStorage.getItem("sandbox-console-density") === "compact"
    ? "compact"
    : "comfortable";
  document.documentElement.dataset.motion = localStorage.getItem("sandbox-console-motion") === "reduced"
    ? "reduced"
    : "standard";
  const requestedSidebar = new URLSearchParams(location.search).get("sidebar");
  document.documentElement.dataset.sidebar = requestedSidebar === "collapsed" ||
    (requestedSidebar !== "expanded" && localStorage.getItem("sandbox-sidebar") === "collapsed")
    ? "collapsed"
    : "expanded";
})();
