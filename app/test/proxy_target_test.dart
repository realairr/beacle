import 'package:beacle/models/models.dart';
import 'package:beacle/widgets/proxy_target_form.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  CaddyField? parse(String s) => CaddyField.parse(
      ProxySite.fromJson({'provider': 'caddy', 'raw_config': s}));
  test('static root changes in place, retaining imports and bind', () {
    const src =
        'https://example.org {\n bind 192.0.2.1\n root * /var/www/docs # keep\n import common_site\n}';
    final field = parse(src)!;
    expect(field.value, '/var/www/docs');
    expect(field.valid('/srv/docs\nfile_server'), isFalse);
    expect(field.render('/srv/site'),
        src.replaceFirst('/var/www/docs', '/srv/site'));
  });
  test('reverse proxy field refuses ambiguous blocks', () {
    expect(parse('x {\n reverse_proxy app:80\n}')!.render('app:81'),
        'x {\n reverse_proxy app:81\n}');
    expect(parse('x {\n reverse_proxy app:80\n root * /srv\n}'), isNull);
    expect(parse('x {\n reverse_proxy app:80 app:81\n}'), isNull);
  });
}
