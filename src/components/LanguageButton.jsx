import { language, setLanguage } from "../lib/language.js";

// Offers the other language, by the name its readers know it by.
export default function LanguageButton() {
  const [other, name] = language === "hi" ? ["en", "English"] : ["hi", "हिन्दी"];
  return (
    <button type="button" className="language-btn" lang={other} onClick={() => setLanguage(other)}>
      {name}
    </button>
  );
}
