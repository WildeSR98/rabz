//! Имя хоста из HTTP-запроса — значение заголовка Host в начале нагрузки.
//!
//! Разбор рассчитан на то, что строка запроса и заголовок Host лежат в первом
//! сегменте данных: так отправляет любой клиент, имя стоит в начале заголовков.

/// Наибольший объём заголовков, который разбираем.
const HEADERS_MAX: usize = 8192;

/// `payload` начинается строкой HTTP-запроса: `МЕТОД цель HTTP/x.y`.
pub fn is_request(payload: &[u8]) -> bool {
    request_line(payload).is_some()
}

/// Строка запроса (без CRLF) и позиция сразу за её переводом строки.
///
/// `None`, если `payload` начинается не со строки запроса.
fn request_line(payload: &[u8]) -> Option<(&[u8], usize)> {
    let end = payload.iter().position(|&byte| byte == b'\n')?;
    let line = payload[..end]
        .strip_suffix(b"\r")
        .unwrap_or(&payload[..end]);
    let mut words = line.split(|&byte| byte == b' ');
    // Метод — только заглавные буквы.
    let method = words.next()?;
    if method.is_empty() || !method.iter().all(u8::is_ascii_uppercase) {
        return None;
    }
    // Последнее слово — версия, перед ним — цель; цель не пуста.
    let mut words = words.rev();
    let version = words.next()?;
    let target = words.next()?;
    (version.starts_with(b"HTTP/") && !target.is_empty()).then_some((line, end + 1))
}

/// Возвращает имя хоста из заголовка Host запроса в начале `payload`.
///
/// Имя — без порта и без точки на конце; срез ссылается на `payload`.
pub fn request_host(payload: &[u8]) -> Option<&[u8]> {
    let (at, len) = request_host_at(payload)?;
    Some(strip_port(&payload[at..at + len]))
}

/// Значение заголовка Host запроса — смещением от начала `payload` и длиной.
///
/// Так считает позиции разреза zapret: значение целиком, с портом, до конца
/// строки заголовка.
pub fn request_host_at(payload: &[u8]) -> Option<(usize, usize)> {
    let (_, start) = request_line(payload)?;
    let mut rest = &payload[start..payload.len().min(start + HEADERS_MAX)];
    while !rest.is_empty() {
        let end = rest.iter().position(|&byte| byte == b'\n')?;
        let header = rest[..end].strip_suffix(b"\r").unwrap_or(&rest[..end]);
        if header.is_empty() {
            // Конец заголовков.
            return None;
        }
        let colon = header.iter().position(|&byte| byte == b':')?;
        let (name, value) = (&header[..colon], header[colon + 1..].trim_ascii());
        if name.eq_ignore_ascii_case(b"host") {
            let at = value.as_ptr() as usize - payload.as_ptr() as usize;
            return Some((at, value.len()));
        }
        rest = &rest[end + 1..];
    }
    None
}

/// Начало метода запроса — смещением от начала `payload`: ноль, если перед
/// методом нет ничего, иначе за ведущими переводами строки.
pub fn method_offset(payload: &[u8]) -> Option<usize> {
    request_line(payload)?;
    Some(
        payload
            .iter()
            .take(2)
            .take_while(|&&byte| byte == b'\r' || byte == b'\n')
            .count(),
    )
}

/// Ответ HTTP с редиректом на чужой домен — признак подмены провайдером.
///
/// Код ответа 302 или 307, а домен второго уровня из `Location:` не совпадает с
/// доменом второго уровня имени хоста запроса. Обычная переадресация сайта на
/// себя неудачей не считается — так же решает zapret.
pub fn is_foreign_redirect(reply: &[u8], host: &[u8]) -> bool {
    let Some(line_end) = reply.iter().position(|&byte| byte == b'\n') else {
        return false;
    };
    let status = &reply[..line_end];
    let Some(version_end) = status.iter().position(|&byte| byte == b' ') else {
        return false;
    };
    let code = &status[version_end..];
    if !status.starts_with(b"HTTP/") || !(code.starts_with(b" 302") || code.starts_with(b" 307")) {
        return false;
    }
    let Some(location) = header_value(&reply[line_end + 1..], b"location") else {
        return false;
    };
    let target = location
        .split_once("://")
        .map_or(location, |(_, rest)| rest)
        .split(['/', '?', '#', ':'])
        .next()
        .unwrap_or("");
    second_level(target.as_bytes()) != second_level(host)
}

/// Значение первого заголовка с именем `name` в заголовках ответа.
fn header_value<'a>(headers: &'a [u8], name: &[u8]) -> Option<&'a str> {
    for line in headers.split(|&byte| byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            // Конец заголовков.
            return None;
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            continue;
        };
        if line[..colon].eq_ignore_ascii_case(name) {
            return std::str::from_utf8(line[colon + 1..].trim_ascii()).ok();
        }
    }
    None
}

/// Последние две метки имени: `a.b.example.com` → `example.com`.
fn second_level(host: &[u8]) -> &[u8] {
    let Some(last) = host.iter().rposition(|&byte| byte == b'.') else {
        return host;
    };
    let Some(before) = host[..last].iter().rposition(|&byte| byte == b'.') else {
        return host;
    };
    &host[before + 1..]
}

/// Убирает порт и точку на конце: `example.com:8080` → `example.com`.
///
/// У адреса IPv6 в квадратных скобках порт стоит за скобкой: `[::1]:8080`.
fn strip_port(host: &[u8]) -> &[u8] {
    let host = host
        .strip_prefix(b"[")
        .and_then(|rest| {
            let end = rest.iter().position(|&byte| byte == b']')?;
            Some(&rest[..end])
        })
        .unwrap_or_else(|| host.split(|&byte| byte == b':').next().unwrap_or(host));
    host.strip_suffix(b".").unwrap_or(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_host() {
        let request = b"GET /index.html HTTP/1.1\r\nHost: www.Example.com\r\nUser-Agent: x\r\n\r\n";
        assert_eq!(request_host(request), Some(&b"www.Example.com"[..]));
        assert!(is_request(request));
        // Порт и точка на конце отбрасываются, лишние пробелы — тоже.
        let request = b"GET / HTTP/1.1\r\nHost: \texample.com:8080 \r\n\r\n";
        assert_eq!(request_host(request), Some(&b"example.com"[..]));
        let request = b"POST http://example.com/a?b=c HTTP/1.0\nhOsT: example.com.\n\n";
        assert_eq!(request_host(request), Some(&b"example.com"[..]));
        // Адреса IPv6 — в скобках и без порта.
        let request = b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:443\r\n\r\n";
        assert_eq!(request_host(request), Some(&b"2001:db8::1"[..]));
        let request = b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n";
        assert_eq!(request_host(request), Some(&b"example.com"[..]));
    }

    #[test]
    fn rejects_other_traffic() {
        assert_eq!(request_host(b""), None);
        assert!(!is_request(b"HTTP/1.1 200 OK\r\n\r\n"));
        assert_eq!(
            request_host(b"HTTP/1.1 200 OK\r\nHost: example.com\r\n"),
            None
        );
        assert_eq!(
            request_host(b"GET / HTTP/1.1\r\nX-Host: example.com\r\n\r\n"),
            None
        );
        assert_eq!(
            request_host(b"get / HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            None
        );
        // Заголовки кончились, имени не было.
        assert_eq!(
            request_host(b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\nbody"),
            None
        );
        // Пустое значение — пустое имя, а не паника.
        assert_eq!(
            request_host(b"GET / HTTP/1.1\r\nHost:\r\n\r\n"),
            Some(&b""[..])
        );
    }

    #[test]
    fn host_in_later_segment_is_not_found() {
        // Строка запроса пришла отдельно от заголовков: имени в этом сегменте нет.
        assert_eq!(request_host(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn foreign_redirect_is_told_from_own() {
        let blocked =
            b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/?host=example.com\r\n\r\n";
        assert!(is_foreign_redirect(blocked, b"example.com"));
        assert!(is_foreign_redirect(
            b"HTTP/1.0 307 Temporary Redirect\nlocation: https://stub.io/x\n",
            b"www.example.com"
        ));
        // Переадресация внутри своего домена, другой код, без Location — не неудача.
        assert!(!is_foreign_redirect(
            b"HTTP/1.1 302 Found\r\nLocation: https://www.example.com/login\r\n\r\n",
            b"example.com"
        ));
        assert!(!is_foreign_redirect(
            b"HTTP/1.1 301 Moved\r\nLocation: http://other.io/\r\n\r\n",
            b"example.com"
        ));
        assert!(!is_foreign_redirect(
            b"HTTP/1.1 302 Found\r\n\r\n",
            b"example.com"
        ));
        assert!(!is_foreign_redirect(
            b"HTTP/1.1 200 OK\r\n\r\n",
            b"example.com"
        ));
        assert!(!is_foreign_redirect(b"<html>503</html>", b"example.com"));
    }

    #[test]
    fn second_level_domains() {
        assert_eq!(second_level(b"a.b.example.com"), b"example.com");
        assert_eq!(second_level(b"example.com"), b"example.com");
        assert_eq!(second_level(b"localhost"), b"localhost");
        assert_eq!(second_level(b"co.uk"), b"co.uk");
    }

    #[test]
    fn every_truncation_is_safe() {
        let reply = b"HTTP/1.1 302 Found\r\nLocation: http://warning.rt.ru/\r\n\r\n";
        for cut in 0..reply.len() {
            let _ = is_foreign_redirect(&reply[..cut], b"example.com");
        }
        let request = b"GET / HTTP/1.1\r\nHost: www.example.com\r\nAccept: */*\r\n\r\n";
        for cut in 0..request.len() {
            let _ = request_host(&request[..cut]);
            let _ = is_request(&request[..cut]);
        }
    }
}
