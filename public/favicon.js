(() => {
    const fallbackSvg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#f97316"/><path d="M16 48V22l16-10 16 10v26H16zm8-3h7V33h-7v12zm9 0h7V33h-7v12z" fill="#fff"/></svg>';
    const favicon = document.createElement('link');
    favicon.rel = 'icon';
    favicon.type = 'image/svg+xml';
    favicon.href = `data:image/svg+xml,${encodeURIComponent(fallbackSvg)}`;
    document.head.append(favicon);

    window.setSchoolFavicon = (logoData) => {
        const match = typeof logoData === 'string'
            ? logoData.match(/^data:image\/(png|jpeg|webp);base64,[a-z0-9+/]+={0,2}$/i)
            : null;
        if (!match) {
            favicon.type = 'image/svg+xml';
            favicon.href = `data:image/svg+xml,${encodeURIComponent(fallbackSvg)}`;
            return;
        }
        favicon.type = `image/${match[1].toLowerCase()}`;
        favicon.href = logoData;
    };

    fetch('/api/public/init')
        .then((response) => response.ok ? response.json() : null)
        .then((data) => window.setSchoolFavicon(data?.settings?.logo_sekolah || ''))
        .catch(() => window.setSchoolFavicon(''));
})();