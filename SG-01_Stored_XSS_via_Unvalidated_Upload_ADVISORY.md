# Stored Cross-Site Scripting via Unvalidated File Upload in Smart Gallery

**Status:** Private draft. Do not publish until the vendor has responded or the agreed disclosure window has ended.

**Vendor:** Projectworlds (publisher of the "Smart Gallery" sample project)
**Product:** Smart Gallery (Django photo gallery)
**Affected version:** Archive `smart_gallery.zip` as distributed (source reviewed; framework Django 5.0.2). No application version string exists in the source.
**Vulnerability class:** Unrestricted file upload leading to stored cross-site scripting (CWE-434, CWE-79)
**Severity:** High, CVSS 3.1 7.6 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:H/I:L/A:N`)

---

## Summary

The photo upload handler in Smart Gallery accepts arbitrary file content from any authenticated user, not only images. Files are stored using the extension supplied in the client filename and are served from the application's own origin with a `text/html` content type when the extension is `.html`. There is no authentication check on the served file and no Content-Security-Policy. An attacker can therefore host script on the application origin and run it in the browser of any user who opens the link.

## Affected Code

| File | Lines | Role |
|---|---|---|
| `core/gallery/views.py` | 59–64 | Upload handler. `Photo.objects.create(user=request.user, image=image_file)` bypasses form validation. |
| `core/gallery/forms.py` | 10–13 | `PhotoUploadForm`, the only validating path, is not used by the upload view. |
| `core/gallery/models.py` | 14 | `ext = filename.split('.')[-1]`. The extension is taken from the client filename. |
| `core/gallery/templates/gallery/upload.html` | 97 | `accept="image/*"` is a client-side hint only. |
| `core/core/urls.py` | 24 | `static(settings.MEDIA_URL, ...)` serves uploaded files publicly when `DEBUG=True`. |

**Relevant code (views.py):**

```python
images = request.FILES.getlist('image')
...
photo = Photo.objects.create(user=request.user, image=image_file)
```

## Root Cause

1. The upload view writes the file directly to the model, skipping `PhotoUploadForm`. The `ImageField` validation runs only through `form.is_valid()`, so it never executes.
2. The stored filename extension comes from the attacker-supplied name.
3. Uploaded files are served from the same origin as the application, with `Content-Type: text/html` for `.html` names, and with no CSP.

## Reproduction

Test on a local instance only, with synthetic accounts.

1. Register and log in as a test user.
2. Upload a file containing HTML markup, named with a `.html` extension, to `/upload/` as the `image` field. Expected: rejected. Observed: HTTP 302 (accepted).
3. Request the stored file at `/media/photos/<uuid>.html` with no cookies. Observed: HTTP 200, `Content-Type: text/html`, body identical to the upload.
4. Open the stored URL in a browser while logged in. A script in the file executes in the application origin.

**Observed in a local jsdom simulation:** the script's same-origin request returned the authenticated page for a logged-in session and the login page for an anonymous session.

## Impact

- A user can host script on the application origin.
- Any logged-in user who opens the link runs that script with their own session. It can read authenticated pages and issue authenticated requests.
- Stored content is publicly retrievable by anyone holding its URL.

## Expected vs. Actual Behavior

| | Expected | Actual |
|---|---|---|
| Non-image upload | Rejected | Accepted and stored |
| Served `.html` file | Not executed on the application origin | Served as `text/html` on the application origin |
| Access to served file | Authorized | Public |

## Suggested Remediation

1. Validate every upload through `PhotoUploadForm` and a Pillow image check (`Image.open` plus `verify()`), with an allowlist of formats.
2. Derive the stored extension from the detected format, never from the client filename.
3. Serve user media through an authorized view, not `static()`.
4. Add `Content-Security-Policy: default-src 'none'; img-src 'self'` and `Content-Disposition: attachment` for non-image responses.

```python
from django.core.exceptions import ValidationError
from PIL import Image

ALLOWED_FORMATS = {'JPEG', 'PNG', 'WEBP', 'GIF'}

def validate_image(f):
    f.seek(0)
    try:
        with Image.open(f) as im:
            im.verify()
            fmt = im.format
    except Exception:
        raise ValidationError("Not a valid image.")
    f.seek(0)
    if fmt not in ALLOWED_FORMATS:
        raise ValidationError("Unsupported image type.")
    return fmt
```

## Limitations

- Script execution was verified in jsdom, not a full browser.
- The face-detection pipeline was not exercised; the test environment stubbed the AI dependencies. The finding does not depend on it.
- The "previously undisclosed" status is not verified. Searches were not exhaustive.
