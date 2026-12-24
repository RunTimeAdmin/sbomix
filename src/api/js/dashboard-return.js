// Served by /dashboard to a browser arriving from another site (Stripe, an email
// link), which leaves out the SameSite=Strict session cookie. Opening the
// dashboard from our own page sends it. Only the upgraded flag is passed on.
const upgraded = new URLSearchParams(window.location.search).get("upgraded") === "1";
window.location.replace(upgraded ? "/dashboard?upgraded=1" : "/dashboard");
