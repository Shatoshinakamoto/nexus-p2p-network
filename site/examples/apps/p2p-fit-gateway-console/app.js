(function () {
  const out = document.getElementById('out');
  const baseEl = document.getElementById('base');
  const tokEl = document.getElementById('tok');

  function show(obj) {
    out.textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  }

  async function callGw(path) {
    const base = baseEl.value.trim().replace(/\/+$/, '');
    const headers = {};
    if (tokEl.value) headers.Authorization = 'Bearer ' + tokEl.value.trim();
    const res = await fetch(base + path, { headers });
    const data = await res.json();
    show({ status: res.status, data });
  }

  document.getElementById('btn-health').addEventListener('click', () => {
    callGw('/health').catch((e) => show(String(e)));
  });
  document.getElementById('btn-models').addEventListener('click', () => {
    callGw('/v1/models').catch((e) => show(String(e)));
  });
})();
