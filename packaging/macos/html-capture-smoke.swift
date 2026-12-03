import Foundation
import WebKit

@MainActor
enum CaptureSmoke {
    private static let helpers = """
        const find = (selector) => document.querySelector(selector);
        const rows = () => [...document.querySelectorAll('#history-rows tr[data-row-id]')];
        const selected = () => find('#history-rows tr[data-selected="true"]')?.dataset.rowId;
        const state = () => find('#capture-status')?.dataset.state;
        const wait = async (test) => {
            const until = performance.now() + 7000;
            do {
                if (test()) return true;
                await new Promise(resolve => setTimeout(resolve, 25));
            } while (performance.now() < until);
            return false;
        };
        """

    static func run(
        webView: WKWebView, closeWindow: @escaping () -> Void,
        finish: @escaping (Bool) -> Void, closing: Bool
    ) {
        webView.callAsyncJavaScript(helpers + "\n" + """
            const open = find('#open-project');
            const search = find('#search');
            const start = find('#capture-start');
            const settings = find('#proxy-settings-toggle');
            const panel = find('#proxy-settings-panel');
            const host = find('#capture-host');
            const port = find('#capture-port');
            const appearance = find('#settings-appearance-nav');
            const listeners = find('#settings-listeners-nav');
            const editor = find('#capture-editor');
            const edit = find('#capture-edit');
            const visible = (element) => element?.getClientRects().length > 0 &&
                                         getComputedStyle(element).visibility === 'visible';
            if (window.wiresiftCapabilities?.capture !== true ||
                find('#capture-controls')?.hidden !== false || !open || !search || !start) return null;
            find('#project-menu-toggle')?.click();
            if (!find('#project-menu')?.open) return null;
            open.click();
            if (!await wait(() => !search.disabled && rows().length === 2)) return null;
            search.value = 'inventory';
            search.dispatchEvent(new Event('input', { bubbles: true }));
            search.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
            if (!await wait(() => !start.disabled && rows().length === 1 && selected() === '1')) return null;
            if (!settings || settings.disabled || !visible(settings) || visible(panel)) return null;
            settings.click();
            if (!await wait(() => visible(panel) && [host, port].every(
                (field) => panel.contains(field) && visible(field) && !field.disabled
            ))) return null;
            if (![appearance, listeners, editor, edit, find('#proxy-listeners tbody tr')].every(visible)) return null;
            appearance.click();
            if (appearance.getAttribute('aria-current') !== 'page' || visible(editor) ||
                !visible(find('#settings-theme')) || find('#settings-theme').value !== find('#theme').value) return null;
            listeners.click();
            if (listeners.getAttribute('aria-current') !== 'page' || !visible(editor) || !visible(port)) return null;
            edit.click();
            if (edit.getAttribute('aria-expanded') !== 'false' || visible(editor)) return null;
            edit.click();
            if (edit.getAttribute('aria-expanded') !== 'true' || !visible(editor)) return null;
            host.value = '127.0.0.1';
            host.dispatchEvent(new Event('change', { bubbles: true }));
            port.value = '0';
            port.dispatchEvent(new Event('input', { bubbles: true }));
            if (!visible(settings) || settings.disabled) return null;
            settings.click();
            if (!await wait(() => !visible(panel) && visible(search) && visible(start) && !start.disabled &&
                search.value === 'inventory' && rows().length === 1 && selected() === '1')) return null;
            start.click();
            if (!await wait(() => state() === 'running' || state() === 'error') || state() !== 'running') return null;
            if (!['#open-project', '#new-project'].every(
                (selector) => find(selector)?.disabled
            ) || find('#workspace-target').disabled || find('#workspace-proxy').disabled || search.disabled || rows().length !== 1) return null;
            return find('#capture-address')?.textContent;
            """, arguments: [:], in: nil, in: .page) { result in
            guard let address = (try? result.get()) as? String,
                  let port = UInt16(address.dropFirst("127.0.0.1:".count)),
                  port > 0, address == "127.0.0.1:\(port)" else {
                fail("starting local capture", finish: finish)
                return
            }
            do {
                try FileHandle.standardOutput.write(contentsOf: Data("{\"address\":\"\(address)\"}\n".utf8))
            } catch {
                fail("reporting the local listener", finish: finish)
                return
            }
            observe(webView, closeWindow: closeWindow, finish: finish, closing: closing)
        }
    }

    private static func observe(
        _ webView: WKWebView, closeWindow: @escaping () -> Void,
        finish: @escaping (Bool) -> Void, closing: Bool
    ) {
        webView.callAsyncJavaScript(helpers + "\n" + """
            const locale = find('#locale').value;
            const copy = window.wiresiftLocales[locale].captureCounts;
            const expected = copy.replace('{saved}', expectedMarkers.length).replace('{skipped}', '0').replace('{failed}', '0');
            const historyReady = () => rows().length === expectedMarkers.length + 1;
            const search = find('#search');
            if (!await wait(() => state() === 'running' && find('#capture-counts').textContent === expected &&
                 historyReady()) || selected() !== '1' || search.value !== 'inventory') return false;

            const filter = (value) => {
                search.value = value;
                search.dispatchEvent(new Event('input', { bubbles: true }));
                search.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
            };
            filter('health-check');
            if (!await wait(() => rows().length === 1 && selected() === '2')) return false;
            filter('inventory');
            if (!await wait(historyReady)) return false;

            const markers = new Set();
            for (const row of rows().filter(row => row.dataset.rowId !== '1')) {
                const button = row.querySelector('.row-button');
                if (!button || button.disabled) return false;
                button.click();
                let marker;
                if (!await wait(() => {
                    marker = expectedMarkers.find(value => find('#request-message').textContent.includes(value));
                    return marker && selected() === row.dataset.rowId &&
                        find('#response-message').textContent.includes('wire-check-response');
                })) return false;
                markers.add(marker);
            }
            if (state() !== 'running' || markers.size !== expectedMarkers.length) return false;
            const selectionBeforeStop = selected();
            find('#workspace-target').click();
            if (!await wait(() => find('#workspace-target').getAttribute('aria-current') === 'page' &&
                [...document.querySelectorAll('#resource-tree button[data-resource-kind="origin"]')]
                    .some(button => button.dataset.resourceLabel.includes('127.0.0.1:')))) return false;
            find('#workspace-proxy').click();
            if (!await wait(() => state() === 'running' && historyReady() && selected() === selectionBeforeStop &&
                search.value === 'inventory' && find('#workspace-proxy').getAttribute('aria-current') === 'page')) return false;
            if (closeAfterCapture) return true;
            const stop = find('#capture-stop');
            if (!stop || stop.disabled) return false;
            const projectStatus = window.wiresiftLocales[locale].selectedProject.replace(
                '{project}', find('#project-name').textContent
            );
            stop.click();
            return await wait(() => state() === 'stopped' && historyReady() &&
                selected() === selectionBeforeStop && search.value === 'inventory' && !find('#open-project').disabled &&
                find('#status-text').textContent === projectStatus);
            """, arguments: ["expectedMarkers": closing ? ["capture-before-window-close"] : ["capture-one", "capture-two"],
                             "closeAfterCapture": closing],
            in: nil, in: .page) { result in
            guard (try? result.get()) as? Bool == true else {
                fail("checking live history and capture shutdown", finish: finish)
                return
            }
            if closing { closeWindow() }
            else { finish(true) }
        }
    }

    private static func fail(_ stage: String, finish: (Bool) -> Void) {
        FileHandle.standardError.write(Data("The WKWebView capture check failed while \(stage).\n".utf8))
        finish(false)
    }
}
