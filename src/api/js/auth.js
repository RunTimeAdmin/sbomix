// /auth confirm page: take the sign-in token out of the address bar and history.
history.replaceState(null, "", "/auth");
