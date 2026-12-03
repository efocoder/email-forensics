# HTML forms and resource observations

Static forms retain action, resolved action/status, method, input names/types (not input values), password-input presence, associated `for` labels where encountered, submit controls and action overrides. Forms are never submitted or populated. The tokenizer does not guarantee browser-equivalent label/control association for malformed nesting.

Resource observations preserve element/attribute context for images, srcset candidates, stylesheets, scripts, frames, objects, embeds, audio/video/track and related supported references. Their destinations are examined offline and never loaded. Remote presence alone does not establish tracking.

Static observations include comments, metadata, active-content declarations, explicit hidden/aria-hidden/style visibility hints, small declared image dimensions and password fields. These are source properties, not computed display or intent. CSS is not evaluated; layout, responsive behavior and actual recipient visibility remain indeterminate. Contextual credential/payment interpretation is deferred to D.3.
