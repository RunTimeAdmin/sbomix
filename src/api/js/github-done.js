// GitHub sign-in callback: strip the GitHub params from the URL, then open the
// dashboard by script so the browser sends the SameSite=Strict session cookie.
history.replaceState(null, "", "/auth");
window.location.replace("/dashboard");
