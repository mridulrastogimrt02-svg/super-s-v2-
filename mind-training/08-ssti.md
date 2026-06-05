# 🧪 Server-Side Template Injection (SSTI)

Template engines render user input as code. When input reaches a template context without sanitization,
attackers execute arbitrary expressions — from information disclosure to full RCE. Pays $2K–$30K. Pays 10x what XSS pays because the execution happens server-side.

## Triggers — What to Look For

- **Reflection in rendered output**: Input like `{{7*7}}` returns `49` instead of the literal string
- **Template error messages**: Stack traces mentioning Jinja2, Twig, Freemarker, Thymeleaf, Pebble, Velocity, Mako, or Smarty
- **Dynamic content generation**: Email templates, PDF generators, invoice renderers, CMS page builders, notification systems
- **Parameters in URL paths or POST bodies** that appear in rendered HTML without encoding (but aren't classic reflected XSS)
- **Blind timing differences**: Injecting a sleep/delay expression causes measurable response time change
- **Spring Boot / Java stack**: Thymeleaf is the default — every Spring app is a candidate

## Mind Training — Patterns from Real Bugs

1. **"Fingerprint the engine BEFORE you try RCE — each engine has a unique expression syntax tree"**
   → The classic detection polyglot `${{<%[%'"}}%\` triggers different errors per engine. Twig returns `{# comment #}`, Jinja2 errors on `<%`, Freemarker errors on `${}`. Map the error → identify the engine → select the right chain.

2. **"Error messages ARE the vulnerability — a template parse error proves injection"**
   → Vladko312 (2022), private program, $3,500: Found a contact form where `{{invalid` returned a Jinja2 `TemplateSyntaxError` in the response. The error itself proved server-side evaluation. Chained to RCE via MRO class traversal.

3. **"Jinja2 MRO chain — walk the class hierarchy to reach os.popen"**
   → The classic Jinja2 RCE path: access `''.__class__.__mro__[1].__subclasses__()` to enumerate all loaded Python classes, find `subprocess.Popen` or `os._wrap_close`, and call it. Every Jinja2 SSTI follows this pattern — the index number changes per Python version.

4. **"Thymeleaf preprocessor expressions bypass input filters with TAB characters"**
   → Dawid Bakaj (2026), CVE-2026-40478, CVSS 9.1: Thymeleaf's `__${expression}__` preprocessor syntax allows RCE. WAFs blocked the standard syntax, but inserting TAB characters (`\t`) between tokens bypassed the filter while Thymeleaf still parsed it. Spring Boot default = Thymeleaf everywhere.

5. **"Twig uses _self.env — if you see Symfony, test for Twig SSTI immediately"**
   → Twig SSTI in Symfony apps typically chains through `_self.env.registerUndefinedFilterCallback()` and then calls `exec()`. The `{{_self}}` probe returning an object dump confirms Twig is evaluating.

6. **"Freemarker has built-in RCE via new() — no chain walking needed"**
   → Freemarker's `<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}` is a direct RCE primitive. Any Java app using Freemarker with user-controlled template content is immediately Critical.

7. **"Blind SSTI — use timing when there's no output reflection"**
   → When output isn't reflected (email templates, PDF generators, async jobs), inject expressions that cause delays. For Jinja2: a loop iterating millions of times. For Freemarker: `Thread.sleep()` via reflection. A 5-second delay vs instant response confirms blind SSTI.

8. **"PDF generators are SSTI goldmines — they MUST render templates"**
   → Invoice generators, report builders, and certificate creators almost always use a template engine to merge data into a layout. The template context often includes more variables than the web UI exposes — test every parameter that appears in the generated PDF.

9. **"SSTI in email templates = stored RCE triggered on every send"**
   → When admin panels let you customize email templates, SSTI in the template body executes every time that email is sent. This is stored SSTI — more impactful than reflected because it persists and re-triggers.

10. **"Pebble and Velocity are Java engines that fly under the radar"**
    → Orange Tsai (2019), Uber, $10,000: Found SSTI in a lesser-known Java template engine. Researchers focus on Jinja2/Twig but miss Pebble (`{{ variable.class.forName("java.lang.Runtime") }}`) and Velocity (`#set($x="".getClass().forName("java.lang.Runtime"))`) in Java stacks.

11. **"Double rendering = double danger — template output fed back into another template pass"**
    → Some apps render a template, then render the output again (e.g., CMS preview). First pass: inject template syntax that looks harmless. Second pass: it gets evaluated. Test by nesting: `{{'{{'}}7*7{{'}}'}}` — if `49` appears, double rendering is confirmed.

12. **"Sandbox escapes exist for every engine — 'sandboxed' does NOT mean safe"**
    → Twig's sandbox mode has been bypassed multiple times. Jinja2's `SandboxedEnvironment` can be escaped via `|attr()` filter to access dunder methods. Never accept "sandboxed template engine" as a mitigating factor without testing the specific version.

## Validation Checklist

- [ ] **Confirmed evaluation**: Mathematical expression (e.g., `{{7*7}}` → `49`) or error message proves server-side template processing
- [ ] **Engine identified**: Error messages, behavior differences, or response patterns confirm the specific engine and version
- [ ] **RCE achieved or provable**: Demonstrated command execution, file read, or clear path to RCE via known chain for the identified engine
- [ ] **Not a client-side template**: Confirmed execution happens server-side (not AngularJS/Vue client-side template injection, which is XSS)
- [ ] **Reproducible PoC**: Step-by-step reproduction with a benign proof command (e.g., `id`, `hostname`, reading `/etc/hostname`)

## Escalation Paths

- **Information Disclosure → RCE**: Start with `{{config}}` or `{{settings}}` to leak secrets, then escalate to full command execution via class traversal chains
- **Blind SSTI → Confirmed RCE**: Use OOB callbacks (DNS/HTTP to your server) to exfiltrate command output when there's no direct reflection
- **Low-privilege template editor → Admin RCE**: If any user role can edit templates (email, notification, CMS), SSTI gives them server-level code execution — massive privilege escalation
- **SSTI → Internal network pivot**: Once you have RCE, demonstrate SSRF to internal metadata endpoints or read cloud credentials to show lateral movement potential
- **Single endpoint → Stored persistent RCE**: If the template is saved (email templates, CMS pages), every future render re-triggers — escalate from one-shot to persistent

## NEXT — Related Classes for Chaining

- **→ [05-ssrf.md](05-ssrf.md)**: SSTI with RCE enables SSRF to cloud metadata — chain for cloud account takeover
- **→ [03-xss.md](03-xss.md)**: Client-side template injection (AngularJS/Vue) is XSS, not SSTI — know the difference for correct classification
- **→ [09-file-upload.md](09-file-upload.md)**: Upload a template file (.html, .twig, .j2) that gets rendered server-side — file upload → SSTI → RCE chain
