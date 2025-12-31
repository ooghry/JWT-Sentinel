# JWT Sentinel v3 - Security Analyst Tool

![Version](https://img.shields.io/badge/version-3.0.0-blue.svg)
![License](https://img.shields.io/badge/license-MIT-green.svg)

> [!IMPORTANT]
> **🤖 AI Generated Code / کد نویسی شده توسط هوش مصنوعی**
>
> **English:** This entire project, including architecture, logic, UI components, and security analysis algorithms, was designed and coded by Artificial Intelligence.
>
> **فارسی:** تمام بخش‌های این پروژه، شامل معماری، منطق، رابط کاربری و الگوریتم‌های تحلیل امنیتی، تماماً توسط هوش مصنوعی طراحی و کدنویسی شده است.

---

## 🇬🇧 English Description

**JWT Sentinel v3** is an advanced browser extension designed for security analysts, penetration testers, and developers. It passively monitors web traffic to detect, capture, and analyze JSON Web Tokens (JWS & JWE). Unlike simple decoders, it performs deep semantic analysis, correlates tokens across different contexts, and maps security flaws to OWASP standards.

### 🚀 Key Features

*   **🛡️ Advanced Traffic Monitoring:**
    *   Intercepts tokens from HTTP Headers (`Authorization`), Cookies, `localStorage`, `sessionStorage`, URL Parameters, Request/Response Bodies, and **WebSockets**.
*   **🔍 Deep Analysis (JWS & JWE):**
    *   Full support for **JWE** (Encrypted Tokens) identification.
    *   Detects weak algorithms (`none`, `HS256`, `RSA1_5`).
    *   Identifies injection risks in `kid`, `jku`, and `x5u` headers.
*   **🧠 Semantic & Privilege Analysis:**
    *   Analyzes claims for privilege escalation risks (Admin, Root, Wildcard permissions).
    *   Checks for **OIDC** compliance and **Token Binding** mechanisms (DPoP, mTLS).
    *   Validates context (Issuer mismatch, Audience checks).
*   **🔗 Correlation Engine:**
    *   Automatically groups related tokens.
    *   Detects **Token Rotation**, Replay Attacks, and Cross-Domain Leakage.
    *   Identifies when different tokens share the same `sub` or `jti`.
*   **📊 Risk Scoring System:**
    *   Grades tokens (A to F) based on **OWASP ASVS** and **JWT Best Current Practices**.
*   **⚔️ Integrated Repeater:**
    *   Send tokens directly to a built-in Repeater to modify requests and test for vulnerabilities.
*   **📉 Payload Diff & Timeline:**
    *   Compare two tokens to see exactly which claims changed (useful for privilege escalation testing).
    *   Visual timeline of token usage and lifecycle events.
*   **📂 Export Data:**
    *   Export findings to JSON or CSV with date-range filtering.

### 🛠️ Installation (Developer Mode)

1.  Clone the repository.
2.  Run `npm install` to install dependencies.
3.  Run `npm run build` to compile the extension.
4.  Open Chrome/Edge and go to `chrome://extensions`.
5.  Enable **Developer mode**.
6.  Click **Load unpacked** and select the `dist` folder.

---

## 🇮🇷 توضیحات فارسی

<div dir="rtl" align="right">

**JWT Sentinel v3** یک افزونه مرورگر پیشرفته است که برای تحلیلگران امنیت، تست‌نفوذگران و توسعه‌دهندگان طراحی شده است. این ابزار به صورت غیرفعال (Passive) ترافیک وب را رصد کرده و توکن‌های JWT (هم JWS و هم JWE) را شناسایی، استخراج و تحلیل می‌کند. برخلاف دیکودرهای ساده، این ابزار تحلیل‌های معنایی عمیق انجام داده و آسیب‌پذیری‌ها را بر اساس استانداردهای OWASP گزارش می‌دهد.

</div>

### 🚀 قابلیت‌های اصلی

*   **🛡️ پایش پیشرفته ترافیک:**
    *   استخراج توکن از هدرهای HTTP، کوکی‌ها، `localStorage`، `sessionStorage`، پارامترهای URL، بدنه درخواست/پاسخ و حتی **WebSocket**.
*   **🔍 تحلیل عمیق (JWS & JWE):**
    *   پشتیبانی کامل از توکن‌های رمزنگاری شده (**JWE**).
    *   شناسایی الگوریتم‌های ضعیف (مانند `none`, `HS256`) و کلیدهای آسیب‌پذیر.
    *   بررسی تزریق کد در هدرهای `kid`، `jku` و `x5u`.
*   **🧠 تحلیل معنایی و سطح دسترسی:**
    *   بررسی سطح دسترسی (Privilege Escalation) و شناسایی دسترسی‌های خطرناک (Admin/Root).
    *   بررسی انطباق با استانداردهای **OIDC** و مکانیزم‌های **Token Binding** (مثل DPoP).
*   **🔗 موتور همبستگی (Correlation Engine):**
    *   گروه‌بندی خودکار توکن‌های مرتبط.
    *   تشخیص چرخش توکن (Rotation)، حملات Replay و نشت توکن بین دامنه‌ها.
*   **📊 سیستم امتیازدهی ریسک:**
    *   نمره‌دهی به امنیت توکن (A تا F) بر اساس استانداردهای **OWASP ASVS**.
*   **⚔️ ریپیتر داخلی (Repeater):**
    *   قابلیت ارسال توکن به ریپیتر جهت تغییر درخواست و تست آسیب‌پذیری‌ها بدون نیاز به ابزار جانبی.
*   **📉 مقایسه (Diff) و تایم‌لاین:**
    *   مقایسه دو توکن برای مشاهده تغییرات دقیق در Payload (مناسب برای تست‌های افزایش سطح دسترسی).
    *   نمایش نمودار زمانی استفاده از توکن.
*   **📂 خروجی گرفتن (Export):**
    *   امکان خروجی گرفتن از داده‌ها به فرمت JSON و CSV با قابلیت فیلتر بر اساس تاریخ و زمان.

### 🛠️ راهنمای نصب (حالت توسعه‌دهنده)

1.  مخزن پروژه را کلون کنید.
2.  دستور `npm install` را اجرا کنید تا پیش‌نیازها نصب شوند.
3.  دستور `npm run build` را اجرا کنید تا بیلد نهایی ساخته شود.
4.  در مرورگر کروم یا اج به آدرس `chrome://extensions` بروید.
5.  گزینه **Developer mode** را فعال کنید.
6.  روی **Load unpacked** کلیک کرده و پوشه `dist` را انتخاب کنید.

---
