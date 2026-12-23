"use strict";

// The example incident on the page: approving it plays the rest of the timeline.
const AFTER_APPROVAL = [
  ["14:03:02", "You approved the fix. Your name is in the audit log."],
  ["14:03:03", "Inventory deployment restarted, once."],
  ["14:03:40", "Error rate is back under 5%. Incident resolved, postmortem ready."],
];

document.getElementById("approve").addEventListener("click", () => {
  document.getElementById("gate").hidden = true;
  const delay = matchMedia("(prefers-reduced-motion: reduce)").matches ? 0 : 900;
  AFTER_APPROVAL.forEach(([at, text], index) => {
    setTimeout(() => {
      const item = document.createElement("li");
      const time = document.createElement("time");
      const detail = document.createElement("span");
      time.textContent = at;
      detail.textContent = text;
      item.append(time, detail);
      document.getElementById("timeline").append(item);
      document.getElementById("outcome").textContent = index === AFTER_APPROVAL.length - 1 ? "Fixed and verified." : text;
    }, delay * index);
  });
});
