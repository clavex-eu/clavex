# Login presentation (SP-05)

Use organization branding for names, logos, welcome text and colors. Client overrides must belong to the same organization. Branding administrators with `branding:write` can check a fragment through POST `login-template/preview`. A trusted publisher additionally needs `login_templates:write` to replace or remove stored source. Assign both through the protected permission procedure in [Machine delegation](MACHINE_DELEGATION.md). Claims enrichment is a security operation and now requires security read or write authority as appropriate. Update operator roles before cutover.

In the tenant Login Template editor, start with a fragment such as

```html
<section lang="it" style="display:flex;gap:8px;align-items:center">
  <img src="{{.LogoURL}}" alt="{{.CompanyName}}">
  <h2 style="color:{{.PrimaryColor}}">Benvenuti in {{.CompanyName}}</h2>
</section>
```

Use Validate and preview, then Publish layout. Preview uses organization defaults without a requesting client. Live login can substitute that client's name and branding. The same renderer protects both. Clavex owns the rest of the document including transaction state, forms, actions, destinations and browser controls. Preview contains no credentials or login transaction. Display text must be trustworthy and should never ask for credentials. Keep approved logos on controlled HTTPS or local paths.

## Supported fragment

* UTF-8 up to 256 KiB. Use balanced section, article, header, footer, div, span, p, strong, em, b, i, small, h1 through h6, ul, ol, li, figure, figcaption and blockquote. Void elements are br, hr and img. Maximum nesting is 32. Keep under 8192 tokens and at most 256 field substitutions.
* Direct fields only — OrgName, OrgSlug, CompanyName, ClientName, LogoURL, PrimaryColor, WelcomeTitle and WelcomeSubtitle. Use double braces with a leading dot. No functions, methods, loops, conditions or pipelines.
* Localize text directly with lang and dir. Other attributes are title, aria-label, style and image alt and src. Use the configured LogoURL field for image sources. Missing logos are omitted.
* Inline styles support hex colors (color, background-color and border-color), named font families, weight, italic, text alignment, block, inline, inline-block, flex and grid display, flex direction and wrapping, alignment and justification. Use zero, small px or rem values for font-size, line-height, margin, padding, gap, border-radius and border-width. Borders may be solid or dashed. Custom CSS samples in the console stay isolated from the console and login form.
* Remove document wrappers, comments, scripts, events, navigation, forms, classes, IDs, positioning and external style references. Read the validation diagnostic and correct the indicated construct. The rendered fragment is contained above the built-in form.

## Upgrade and recovery

Review original source via the raw endpoint as plain text. Preserve a restricted copy before editing. Drain old renderers and writers together. No migration or source transformation runs. A saved compatible fragment continues after validation on each render. An incompatible source remains stored and inactive. The built-in form retains compatible branding. Read the diagnostic, edit locally, validate and explicitly publish the correction. Invalid submissions leave existing source intact. Empty or null HTML and explicit deletion remove source, so use them only for intentional withdrawal. Draft edits exist only in the editor until published.

Review audit actions login_template.publish, withdraw, reject and fallback under the login_template prefix. Successful writes commit with their audit entry. Validation and authority refusals are separate. Fallback records the source digest per affected render and logs an audit failure without preventing built-in login. Monitor repeated fallback and correct the layout promptly. Do not roll back to an older renderer with incompatible stored source. Recover by deploying a compatible build and explicitly publishing a reviewed version.
