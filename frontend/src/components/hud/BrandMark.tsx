/**
 * The address carries a version because a browser keeps its copy of the file under it. Change it
 * together with the `?v=` on the icon links in `index.html` whenever the master file changes.
 */
const MASTER_ICON = `url("${import.meta.env.BASE_URL}branding/cipherforge-icon.svg?v=1")`;

interface BrandMarkProps {
  /** Sets the size; the mark is square. */
  className?: string;
}

/**
 * The CipherForge mark, drawn from the one master file the favicon and the README banner also come
 * from. That file picks its own level of detail from the size it is shown at (a simplified emblem
 * up to 40 px and the full one above), which inlined markup would lose. It is a background rather
 * than an `<img>` because the console renders no images: the end-to-end scan for active content
 * reports any `<img>`, and that has to stay strict. It is decorative; callers put the product name
 * next to it as text.
 */
export default function BrandMark({ className = "size-8" }: BrandMarkProps) {
  return (
    <span
      aria-hidden="true"
      className={`inline-block shrink-0 bg-contain bg-center bg-no-repeat ${className}`}
      style={{ backgroundImage: MASTER_ICON }}
    />
  );
}
