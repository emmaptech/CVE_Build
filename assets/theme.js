// 밝은 화면 / 어두운 화면을 정한다. 화면을 그리기 전에 실행되도록 <head>에서 바로 읽는다(깜빡임 방지).
// 머리글의 전환 버튼으로 고른 적이 있으면 그 값을, 없으면 기기 설정(다크 모드)을 따른다.
(function () {
  var KEY = 'cve-theme';
  var root = document.documentElement;
  var system = matchMedia('(prefers-color-scheme: dark)');
  var choice = null; // 저장소를 못 쓰는 브라우저에서도 이번 방문 동안은 고른 값을 기억한다
  try {
    var saved = localStorage.getItem(KEY);
    if (saved === 'dark' || saved === 'light') choice = saved;
  } catch (e) {}

  function systemTheme() {
    return system.matches ? 'dark' : 'light';
  }
  function apply() {
    root.dataset.theme = choice || systemTheme();
    document.dispatchEvent(new CustomEvent('themechange'));
  }

  window.cveTheme = {
    get: function () {
      return root.dataset.theme;
    },
    // 기기 설정과 같은 쪽을 고르면 저장을 지워, 다시 기기 설정을 따라가게 한다.
    toggle: function () {
      var next = root.dataset.theme === 'dark' ? 'light' : 'dark';
      choice = next === systemTheme() ? null : next;
      try {
        if (choice) localStorage.setItem(KEY, choice);
        else localStorage.removeItem(KEY);
      } catch (e) {}
      apply();
    },
  };

  apply();
  system.addEventListener('change', apply);
  // 다른 탭에서 바꾸면 이 탭도 따라간다.
  addEventListener('storage', function (e) {
    if (e.key !== KEY) return;
    choice = e.newValue === 'dark' || e.newValue === 'light' ? e.newValue : null;
    apply();
  });
})();
