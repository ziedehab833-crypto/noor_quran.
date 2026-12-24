# ربط واجهة Noor Quran بالخادم

المستودع الظاهر في الصورة يحتوي واجهة ثابتة (`index.html`, `app.js`, `style.css`) ولا يحتوي حالياً على تسجيل دخول أو قاعدة بيانات أو خادم. هذا الملحق يضيف خادماً منفصلاً؛ لا تستبدل ملفات الواجهة عشوائياً.

## 1) تعديل عنوان API في `app.js`

استبدل:

```js
const API='https://api.alquran.cloud/v1';
```

بـ:

```js
const API='https://YOUR-BACKEND-DOMAIN/api/quran';
```

استبدل `YOUR-BACKEND-DOMAIN` بعنوان الخادم المنشور لديك. لا تضع مفاتيح أو أسرار في هذا الملف. واجهة القرآن العامة لا تتطلب مفتاح API حالياً.

## 2) منع إدخال النصوص داخل `innerHTML`

في `app.js`، الدالة `renderAyahs()` الحالية تضع نص الآيات داخل `innerHTML`. استبدلها ببناء عناصر DOM واستخدام `textContent`:

```js
function renderAyahs() {
  const container = $('verses');
  container.replaceChildren();

  ayahs.forEach((a, i) => {
    const verse = document.createElement('span');
    verse.className = `verse ${i === selected ? 'active' : ''}`;
    verse.dataset.i = String(i);
    verse.append(document.createTextNode(a.text + ' '));

    const number = document.createElement('span');
    number.className = 'vnum';
    number.textContent = `۞${a.numberInSurah}`;
    verse.append(number);

    verse.addEventListener('click', () => select(i));
    container.append(verse);
  });
}
```

ويجب كذلك مراجعة `renderCatalog()` واستبدال أي `innerHTML` يحتوي بيانات غير ثابتة بعناصر DOM و`textContent`. لا تضع مدخلات المستخدم أو بيانات التخزين المحلي داخل HTML خام.

## 3) إعداد CORS

اجعل `FRONTEND_ORIGIN` في إعدادات الخادم يساوي أصل موقع Vercel حرفياً، مثل:
`https://noorquran-ashy.vercel.app`

إذا كان لديك نطاق مخصص، استخدمه بدلاً منه. لا تستخدم `*` مع credentials.

## 4) CSRF والجلسة من الواجهة

قبل كل طلب POST:
1. اطلب `GET /auth/csrf-token` باستخدام `credentials: 'include'`.
2. احتفظ بقيمة `csrfToken` في الذاكرة فقط.
3. أرسلها في ترويسة `X-CSRF-Token` مع `credentials: 'include'`.
4. لا تحفظ Session ID أو CSRF token في `localStorage`.

مثال:

```js
const API_BASE = 'https://YOUR-BACKEND-DOMAIN';

async function getCsrfToken() {
  const response = await fetch(`${API_BASE}/auth/csrf-token`, {
    credentials: 'include'
  });
  if (!response.ok) throw new Error('تعذر تجهيز الحماية');
  return (await response.json()).csrfToken;
}
```

لا تضف واجهة تسجيل دخول إلى الموقع إلا إذا كنت تريد فعلاً حسابات مستخدمين؛ الموقع القرآني الحالي لا يحتاج حساباً لتصفح القرآن أو تشغيل التلاوة.

## 5) قاعدة البيانات

نفّذ `schema.sql` على قاعدة PostgreSQL الخاصة بك. لا تجعل قاعدة البيانات عامة على الإنترنت؛ اسمح باتصال الخادم فقط واستخدم TLS وكلمة مرور قوية. جدول الجلسات ينشئه `connect-pg-simple` تلقائياً.

## 6) ملاحظات مهمة

- هذا الخادم مصمم للنشر كخدمة Node طويلة التشغيل (مثل Render أو VPS)، وليس كملف HTML فقط.
- اضبط متغيرات البيئة في لوحة استضافة الخادم، ولا ترفع `.env`.
- يجب ضبط `SMTP_*` لإرسال رسائل الاستعادة فعلياً. من دون SMTP لن تُرسل رسالة، وسيظهر تحذير في سجل الخادم.
- عند استخدام نطاقات مختلفة للواجهة والخادم، تسمح إعدادات الكوكيز بـ `SameSite=None; Secure`. اختبر سياسات ملفات الارتباط في المتصفح المستهدف.
- `SESSION_SECRET` ليس مفتاح API؛ أنشئ قيمة عشوائية قوية ولا تشاركها.
