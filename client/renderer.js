// Page logic. Talks to the main process only through window.api (see preload.js).
const $ = (id) => document.getElementById(id);
let timer;

async function show(user) {
  $('login').hidden = !!user;
  $('chat').hidden = !user;
  $('me').textContent = user ?? '';
  clearInterval(timer);
  if (user) {
    await refresh();
    timer = setInterval(refresh, 2000); // polling: simple, good enough for a demo
  }
}

async function refresh() {
  try {
    const msgs = await api.messages();
    // textContent / append(string) never interpret HTML -> a message can't inject a script (XSS).
    $('log').replaceChildren(...msgs.map((m) => {
      const li = document.createElement('li');
      const name = document.createElement('b');
      name.textContent = m.user;
      li.append(name, m.text);
      return li;
    }));
    $('log').scrollTop = $('log').scrollHeight;
    $('err').textContent = '';
  } catch (e) {
    if (e.message.includes('HTTP 401')) {
      await api.logout();
      show(null);
      $('err').textContent = 'Session expired, please log in again.';
    } else {
      $('err').textContent = 'Server unreachable';
    }
  }
}

$('login').onsubmit = async (e) => {
  e.preventDefault();
  try {
    show(await api.login($('user').value, $('pass').value));
  } catch {
    $('err').textContent = 'Login failed';
  }
};

$('send').onsubmit = async (e) => {
  e.preventDefault();
  const text = $('text').value.trim();
  if (!text) return;
  $('text').value = '';
  await api.send(text).catch(() => ($('err').textContent = 'Send failed'));
  refresh();
};

$('logout').onclick = async () => {
  await api.logout();
  show(null);
};

api.session().then(show);
