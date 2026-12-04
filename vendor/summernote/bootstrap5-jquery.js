(function ($) {
    if (!$ || !window.bootstrap) {
        return;
    }

    function resolveContainer(container) {
        if (!container || container === 'body') {
            return document.body;
        }
        if (container.jquery) {
            return container[0] || document.body;
        }
        if (container.nodeType === 1) {
            return container;
        }
        return document.body;
    }

    $.fn.tooltip = function (option) {
        return this.each(function () {
            if (typeof option === 'string') {
                var instance = bootstrap.Tooltip.getInstance(this);
                if (instance && typeof instance[option] === 'function') {
                    instance[option]();
                }
                return;
            }

            var options = $.extend({
                trigger: 'hover',
                placement: 'bottom',
                container: 'body'
            }, option || {});

            new bootstrap.Tooltip(this, {
                trigger: options.trigger,
                placement: options.placement,
                container: resolveContainer(options.container)
            });
        });
    };

    $.fn.modal = function (option) {
        return this.each(function () {
            var instance = bootstrap.Modal.getOrCreateInstance(this);
            if (option === 'show' || option === 'hide' || option === 'toggle' || option === 'dispose') {
                instance[option]();
            }
        });
    };
})(window.jQuery);
