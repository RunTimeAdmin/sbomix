// Email verified page: click the API key to copy it.
document.getElementById('key').addEventListener('click', function () {
    navigator.clipboard.writeText(this.textContent).then(() => { this.style.borderColor = '#3fb950'; setTimeout(() => this.style.borderColor = '', 1500); });
});
