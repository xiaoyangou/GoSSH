const paths: Record<string, string> = {
  menu: "M3 6h18M3 12h18M3 18h18",
  search: "M17 10a7 7 0 1 1-14 0 7 7 0 0 1 14 0Zm-2 5 6 6",
  workspace: "M4 5l7 7-7 7m9 0h7",
  sessions: "M4 4h16v12H4zM8 20h8M12 16v4",
  files: "M3 5h7l2 3h9v12H3zM3 11h18",
  jobs: "M3 6l2 2 3-4m3 2h10M3 13l2 2 3-4m3 2h10M4 20h2m5 0h10",
  tunnels: "M3 7h17l-4-4m5 14H4l4 4",
  snippets: "M7 7l-5 5 5 5m10-10 5 5-5 5M14 4l-4 16",
  mcp: "M9 7H6a3 3 0 0 0 0 6h3m6-2h3a3 3 0 0 1 0 6h-3M8 17 16 7",
  audit: "M5 3h14v18H5zM9 8h6m-6 4h6m-6 4h4",
  settings:
    "M3 7h4m4 0h10M3 17h10m4 0h4M11 7a2 2 0 1 1-4 0 2 2 0 0 1 4 0Zm6 10a2 2 0 1 1-4 0 2 2 0 0 1 4 0Z",
  eye: "M2 12Q12-4 22 12 12 28 2 12ZM15 12a3 3 0 1 1-6 0 3 3 0 0 1 6 0Z",
  hidden: "M3 3l18 18M9 5Q16 3 22 12l-3 4M5 8l-3 4q5 9 14 6",
  arrow: "M4 12h16m-6-6 6 6-6 6",
};
export function icon(name: string) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("class", "ui-icon");
  svg.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", paths[name]);
  svg.append(path);
  return svg;
}
export function logo() {
  const mark = document.createElement("img");
  mark.src = document.querySelector<HTMLLinkElement>('link[rel="icon"]')!.href;
  mark.alt = "";
  mark.className = "app-icon";
  return mark;
}
