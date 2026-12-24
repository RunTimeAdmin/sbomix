// /verify confirm page: take the token out of the address bar and history, and
// disable the button on submit, because a second post finds the link used.
history.replaceState(null, "", "/verify");
document.getElementById("confirm").addEventListener("submit", function () { this.querySelector("button").disabled = true; });
