<script
    src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit"
    async
    defer>
</script>

<form
    id="kc-form-login"
    class="${properties.kcFormClass!}"
    action="${url.loginAction}"
    method="post"
    novalidate="novalidate">

    <div
        class="cf-turnstile"
        data-sitekey="${turnstileSiteKey}"
        data-action="${turnstileAction!'LOGIN'}"
        data-theme="auto"
        data-callback="turnstileCompleted"
        data-error-callback="turnstileError"
        data-expired-callback="turnstileExpired">
    </div>
</form>

<script>
    let turnstileSubmitted = false;

    function turnstileCompleted(token) {
        if (turnstileSubmitted || !token) {
            return;
        }

        turnstileSubmitted = true;

        const form = document.getElementById("kc-form-login");
        if (form) {
            form.submit();
        }
    }

    function turnstileError() {
        turnstileSubmitted = false;
        console.error("Cloudflare Turnstile failed");
    }

    function turnstileExpired() {
        turnstileSubmitted = false;
    }
</script>
