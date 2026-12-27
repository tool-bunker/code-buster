use crate::config::Config;
use crate::findings::Finding;
use crate::languages::csharp::rules::analyze;
use std::collections::BTreeMap;

fn findings(source: &str, rule: &str) -> Vec<Finding> {
    let sources = BTreeMap::from([("Controllers/Work.cs".to_owned(), source.to_owned())]);
    analyze(
        &sources,
        &Config::defaults(std::env::temp_dir().join("cb-aspnet-lifetimes")),
    )
    .into_iter()
    .filter(|finding| finding.code == rule)
    .collect()
}

#[test]
fn local_database_types_do_not_cross_namespace_or_alias_boundaries() {
    for type_binding in ["using Store = Other.PlainStore;", "using Other;"] {
        let source = format!(
            "using Microsoft.AspNetCore.Mvc; using Microsoft.EntityFrameworkCore; using System.Threading.Tasks; namespace Storage {{ class Store : DbContext {{}} }} namespace Other {{ class PlainStore {{}} }} namespace Web {{ {type_binding} class Work : ControllerBase {{ public void Start([FromServices] Store database) {{ Task.Run(() => Use(database)); }} }} }}"
        );
        assert!(
            findings(&source, "aspnet-background-request-capture").is_empty(),
            "{type_binding}"
        );
    }
    let source = "using Microsoft.AspNetCore.Mvc; using Microsoft.EntityFrameworkCore; using System.Threading.Tasks; namespace Web { class Store : DbContext {} class Work : ControllerBase { public void Start([FromServices] Store database) { Task.Run(() => Use(database)); } } }";
    assert_eq!(
        findings(source, "aspnet-background-request-capture").len(),
        1
    );
}

#[test]
fn excludes_compile_time_operands_and_type_declarations_from_request_reads() {
    for body in [
        "Use(nameof(HttpContext.Request));",
        "Use(typeof(HttpContext));",
        "Use(default(HttpContext));",
        "HttpContext local = null; Use(local);",
        "HttpContext local = null; Use(local is {});",
        "HttpContext @is = null; Use(@is is {});",
        "HttpContext @switch = null; Use(@switch is {});",
        "System.Action<HttpContext> callback = _ => {}; Use(callback);",
        "Use<System.Collections.Generic.Dictionary<string, HttpContext>>();",
    ] {
        let source = format!(
            "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ public void Start() {{ _ = Task.Run(() => {{ {body} }}); }} }}"
        );
        assert!(
            findings(&source, "aspnet-background-request-capture").is_empty(),
            "{body}"
        );
    }
    for body in [
        "Use(nameof(HttpContext)); Use(HttpContext.Request.Path);",
        "helper.nameof(HttpContext);",
    ] {
        let source = format!(
            "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase {{ public void Start() {{ _ = Task.Run(() => {{ {body} }}); }} }}"
        );
        assert_eq!(
            findings(&source, "aspnet-background-request-capture").len(),
            1,
            "{body}"
        );
    }
}

#[test]
fn retains_runtime_request_reads_in_property_patterns() {
    for expression in [
        "context is {}",
        "context is { Request: {} }",
        "context is not {}",
        "context switch { {} => true, _ => false }",
        "captured is { Request: { Path: var path } }",
    ] {
        let source = format!(
            "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ public void Start(HttpContext context) {{ var captured = context; Task.Run(() => Use({expression})); }} }}"
        );
        let actual = findings(&source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 1, "{expression}");
        assert_eq!(actual[0].path, "Controllers/Work.cs");
        assert_eq!(actual[0].line, 1);
        assert_eq!(actual[0].confidence, "medium");
        let root = if expression.starts_with("captured") {
            "captured"
        } else {
            "context"
        };
        assert!(actual[0].message.contains(root));
    }
}

#[test]
fn groups_canonical_controller_request_and_injected_database_captures() {
    let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using System.Threading.Tasks;
class Store : DbContext {}
class Work : ControllerBase {
    private readonly Store _db;
    public Work(Store db) { _db = db; }
    public void Start([FromServices] Store actionDb, HttpResponse response) {
        var context = HttpContext;
        _ = Task.Run(
            async () => {
                Log(context.Request.Path);
                Log(Request.Path);
                await response.WriteAsync("queued");
                await _db.SaveChangesAsync();
                await actionDb.SaveChangesAsync();
            });
        Task.Run(() => Log(this.HttpContext.TraceIdentifier));
    }
}"#;
    let actual = findings(source, "aspnet-background-request-capture");
    assert_eq!(actual.len(), 2);
    assert_eq!(actual[0].path, "Controllers/Work.cs");
    assert_eq!(actual[0].line, 11);
    assert_eq!(actual[0].end_line, 11);
    assert_eq!(actual[0].confidence, "medium");
    assert!(
        actual[0]
            .message
            .contains("Request, _db, actionDb, context, response")
    );
    assert_eq!(actual[1].line, 19);
}

#[test]
fn recognizes_canonical_aliases_and_qualified_request_delegate_ownership() {
    let source = r#"using Mvc = Microsoft.AspNetCore.Mvc;
using Context = global::Microsoft.AspNetCore.Http.HttpContext;
using WorkTask = System.Threading.Tasks.Task;
class Work : Mvc.Controller {
    public void Start(Context context) {
        WorkTask.Run(() => Log(context.Request.Path));
    }
}
global::Microsoft.AspNetCore.Http.RequestDelegate handler = context => {
    global::System.Threading.Tasks.Task.Run(() => Log(context.TraceIdentifier));
};
class Microsoft {}
"#;
    assert_eq!(
        findings(source, "aspnet-background-request-capture")
            .iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![6, 10]
    );
}

#[test]
fn recognizes_explicit_minimal_api_handler_ownership() {
    let source = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
var builder = WebApplication.CreateBuilder(args);
var app = builder.Build();
app.MapGet("/", (HttpContext context) => {
    _ = Task.Run(() => Log(context.Request.Path));
});
void Unregistered(HttpContext context) {
    Task.Run(() => Log(context.Request.Path));
}
"#;
    let actual = findings(source, "aspnet-background-request-capture");
    assert_eq!(actual.len(), 1);
    assert_eq!(actual[0].line, 7);
}

#[test]
fn excludes_awaited_returned_stored_joined_copied_and_separately_scoped_work() {
    let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using Microsoft.EntityFrameworkCore;
using System.Threading.Tasks;
class Work : ControllerBase {
    private readonly DbContext _db;
    public Work(DbContext db) { _db = db; }
    public async Task Start(HttpContext context, IServiceScopeFactory factory) {
        var path = Request.Path.ToString();
        Task.Run(() => Log(path));
        await Task.Run(() => Log(context.Request.Path));
        var pending = Task.Run(() => Log(context.Request.Path));
        await pending;
        Task.Run(() => Log(context.Request.Path)).Wait();
        Task.Run(() => Log(context.Request.Path)).GetAwaiter().GetResult();
        Task.Run(async () => {
            using var scope = factory.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<DbContext>();
            await db.SaveChangesAsync();
        });
        Task.Run(async () => {
            using var db = await dbFactory.CreateDbContextAsync();
            await db.SaveChangesAsync();
        });
        return Task.Run(() => Log(context.Request.Path));
    }
}"#;
    assert!(findings(source, "aspnet-background-request-capture").is_empty());
}

#[test]
fn requires_canonical_types_and_framework_ownership() {
    for source in [
        "using System.Threading.Tasks; class HttpContext {} class Controller {} class Work : Controller { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
        "using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
        "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase { public void Start(Unknown context) { Task.Run(() => Use(context)); } }",
        "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class ControllerBase {} class Work : ControllerBase { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
        "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class HttpContext {} class Work : ControllerBase { public void Start(HttpContext context) { Task.Run(() => Use(context)); } }",
        "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Task {} class Work : ControllerBase { public void Start() { Task.Run(() => Use(Request)); } }",
    ] {
        assert!(
            findings(source, "aspnet-background-request-capture").is_empty(),
            "{source}"
        );
    }
}

#[test]
fn respects_nested_classes_local_shadows_and_other_object_members() {
    let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    public void Start(Unknown Request, HttpContext context) {
        Task.Run(() => Use(Request));
        Task.Run(() => Use(other.context));
        Task.Run(() => { var context = new object(); Use(context); });
        var saved = context;
        saved = new DefaultHttpContext();
        Task.Run(() => Use(saved));
    }
    class Nested {
        public void Start(HttpContext context) {
            Task.Run(() => Use(context));
        }
    }
}
"#;
    assert!(findings(source, "aspnet-background-request-capture").is_empty());
}

#[test]
fn ignores_comments_multiline_verbatim_and_raw_literals() {
    let source = r####"using Microsoft.AspNetCore.Mvc;
using System.Threading.Tasks;
class Work : ControllerBase {
    public void Start() {
        // Task.Run(() => Use(Request));
        /* Task.Run(() => Use(HttpContext)); */
        var regular = "Task.Run(() => Use(Request));";
        var verbatim = @"first ""line""
Task.Run(() => Use(Request));
last";
        var raw = """"
""" Task.Run(() => Use(Request));
/* not a comment */ class Nested : ControllerBase {}
"""";
        Task.Run(() => Use(Request.Path));
    }
}"####;
    let actual = findings(source, "aspnet-background-request-capture");
    assert_eq!(actual.len(), 1);
    assert_eq!(actual[0].line, 15);
}

#[test]
fn reports_only_constructor_field_context_caching() {
    let source = r#"using Microsoft.AspNetCore.Http;
class Cached {
    private readonly HttpContext _context;
    private readonly IHttpContextAccessor _accessor;
    public Cached(
        IHttpContextAccessor accessor
    ) {
        this._context =
            accessor
                .HttpContext!;
        _accessor = accessor;
        var current = accessor.HttpContext;
    }
}
class Safe {
    private HttpContext _context;
    public Safe(IHttpContextAccessor accessor) {
        var _context = accessor.HttpContext;
        Use(_context);
    }
    void Read(IHttpContextAccessor accessor) { _context = accessor.HttpContext; }
}
"#;
    let actual = findings(source, "aspnet-cached-http-context");
    assert_eq!(actual.len(), 1);
    assert_eq!(actual[0].line, 8);
    assert_eq!(actual[0].path, "Controllers/Work.cs");
    assert!(actual[0].message.contains("field _context"));
}

#[test]
fn caches_only_own_context_field_assignments() {
    let source = r#"using Microsoft.AspNetCore.Http;
class Cached {
    private HttpContext Context;
    public Cached(IHttpContextAccessor accessor, Cached other) {
        other.Context = accessor.HttpContext;
        other
            .Context = accessor.HttpContext;
        this.other.Context = accessor.HttpContext;
        Context = accessor.HttpContext;
        this.Context = accessor.HttpContext;
    }
}"#;
    let actual = findings(source, "aspnet-cached-http-context");
    assert_eq!(
        actual
            .iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![9, 10]
    );
    for finding in actual {
        assert_eq!(finding.path, "Controllers/Work.cs");
        assert_eq!(finding.confidence, "medium");
        assert!(finding.message.contains("field Context"));
    }
}

#[test]
fn shares_field_origin_evidence_across_lifetime_rules() {
    let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    private HttpContext Context;
    private HttpRequest Saved;
    Work(IHttpContextAccessor accessor, HttpContext Context, HttpRequest request) {
        Context = accessor.HttpContext;
        this.Context = accessor.HttpContext!;
        Saved = request;
    }
    public void Start() {
        Task.Run(() => Use(Context, Saved));
    }
}"#;
    let cached = findings(source, "aspnet-cached-http-context");
    assert_eq!(cached.len(), 1);
    assert_eq!(cached[0].line, 9);
    assert_eq!(
        cached[0].message,
        "Constructor caches accessor.HttpContext in field Context; retain IHttpContextAccessor and read HttpContext only during the request."
    );
    let captured = findings(source, "aspnet-background-request-capture");
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].line, 13);
    assert_eq!(
        captured[0].message,
        "Discarded Task.Run captures request-scoped Context, Saved after the request may complete."
    );
}

#[test]
fn foreign_assignments_do_not_establish_request_field_origin() {
    for assignment in [
        "other.Context = accessor.HttpContext;",
        "other . Context = accessor.HttpContext;",
        "this.other.Context = accessor.HttpContext;",
        "other.Context = context;",
    ] {
        let source = format!(
            "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ HttpContext Context; Work(IHttpContextAccessor accessor, HttpContext context, Work other) {{ {assignment} }} public void Start() {{ Task.Run(() => Use(Context)); }} }}"
        );
        assert!(
            findings(&source, "aspnet-background-request-capture").is_empty(),
            "{assignment}"
        );
    }
    for assignment in [
        "Context = accessor.HttpContext;",
        "this.Context = accessor.HttpContext;",
        "Context = context;",
        "this.Context = context;",
    ] {
        let source = format!(
            "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase {{ HttpContext Context; Work(IHttpContextAccessor accessor, HttpContext context) {{ {assignment} }} public void Start() {{ Task.Run(() => Use(Context)); }} }}"
        );
        let actual = findings(&source, "aspnet-background-request-capture");
        assert_eq!(actual.len(), 1, "{assignment}");
        assert_eq!(actual[0].path, "Controllers/Work.cs");
        assert_eq!(actual[0].line, 1);
        assert!(actual[0].message.contains("Context"));
    }
}

#[test]
fn endpoint_registration_does_not_borrow_member_tail_bindings() {
    for receiver in ["app", "other.app", "other .\n app", "this.app"] {
        for handler in [
            "(HttpContext context) => { Task.Run(() => Use(context)); }",
            "Handle",
        ] {
            let source = format!(
                r#"using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work {{
    void Register(IEndpointRouteBuilder app, Other other) {{
        {receiver}.MapGet("/", {handler});
    }}
    void Handle(HttpContext context) {{
        Task.Run(() => Use(context));
    }}
}}"#
            );
            let actual = findings(&source, "aspnet-background-request-capture");
            if receiver == "app" {
                assert_eq!(actual.len(), 1, "{handler}");
                assert_eq!(actual[0].path, "Controllers/Work.cs");
                assert_eq!(actual[0].line, if handler == "Handle" { 9 } else { 6 });
                assert_eq!(actual[0].confidence, "medium");
                assert!(actual[0].message.contains("context"));
            } else {
                assert!(actual.is_empty(), "{receiver}: {handler}");
            }
        }
    }
}

#[test]
fn retains_canonical_local_endpoint_receiver_evidence() {
    let source = r#"using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work {
    void Register() {
        IEndpointRouteBuilder app = GetEndpoints();
        app.MapGet("/", (HttpContext context) => {
            Task.Run(() => Use(context));
        });
    }
}"#;
    let actual = findings(source, "aspnet-background-request-capture");
    assert_eq!(actual.len(), 1);
    assert_eq!(actual[0].path, "Controllers/Work.cs");
    assert_eq!(actual[0].line, 8);
    assert_eq!(actual[0].confidence, "medium");
    assert!(actual[0].message.contains("context"));
}

#[test]
fn infers_endpoint_receiver_only_from_the_visible_initializer() {
    let source = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work {
    void Register() {
        var builder = WebApplication.CreateBuilder();
        {
            var app = builder.Build();
            app.MapGet("/proven", (HttpContext context) => {
                Task.Run(() => Use(context));
            });
        }
        {
            var app = new OtherRouter();
            app.MapGet("/unproven", (HttpContext context) => {
                Task.Run(() => Use(context));
            });
        }
    }
}"#;
    let actual = findings(source, "aspnet-background-request-capture");
    assert_eq!(actual.len(), 1);
    assert_eq!(actual[0].path, "Controllers/Work.cs");
    assert_eq!(actual[0].line, 10);
    assert_eq!(actual[0].confidence, "medium");
    assert!(actual[0].message.contains("context"));
}

#[test]
fn endpoint_builder_parameter_does_not_borrow_top_level_initializer() {
    let source = r#"using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
var builder = WebApplication.CreateBuilder();
class Work {
    void Register(OtherBuilder builder) {
        var app = builder.Build();
        app.MapGet("/unproven", (HttpContext context) => {
            Task.Run(() => Use(context));
        });
    }
}"#;
    assert!(findings(source, "aspnet-background-request-capture").is_empty());
}

#[test]
fn rejects_unknown_accessor_context_and_nested_field_ownership() {
    for source in [
        "class HttpContext {} class IHttpContextAccessor {} class Cached { HttpContext _context; Cached(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } }",
        "using Microsoft.AspNetCore.Http; class HttpContext {} class Cached { HttpContext _context; Cached(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } }",
        "using Microsoft.AspNetCore.Http; class Cached { Unknown _context; Cached(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } }",
        "using Microsoft.AspNetCore.Http; class Cached { HttpContext _context; Cached(Unknown accessor) { _context = accessor.HttpContext; } }",
        "using Microsoft.AspNetCore.Http; class Outer { HttpContext _context; class Nested { Nested(IHttpContextAccessor accessor) { _context = accessor.HttpContext; } } }",
        "using Microsoft.AspNetCore.Http; class Cached { HttpContext _context; Cached(IHttpContextAccessor accessor) { var text = @\"_context = accessor.HttpContext;\"; /* _context = accessor.HttpContext; */ } }",
    ] {
        assert!(
            findings(source, "aspnet-cached-http-context").is_empty(),
            "{source}"
        );
    }
}

#[test]
fn resolves_accessor_aliases_and_does_not_borrow_namespace_scoped_imports() {
    let source = r#"using H = Microsoft.AspNetCore.Http;
namespace First {
    using Accessor = H.IHttpContextAccessor;
    class Cached {
        private H.HttpContext _context;
        Cached(global::Microsoft.AspNetCore.Http.IHttpContextAccessor accessor) {
            _context = accessor.HttpContext;
        }
    }
}
namespace Second {
    class Unknown {
        private H.HttpContext _context;
        Unknown(Accessor accessor) { _context = accessor.HttpContext; }
    }
}
"#;
    let actual = findings(source, "aspnet-cached-http-context");
    assert_eq!(actual.len(), 1);
    assert_eq!(actual[0].line, 7);
}

#[test]
fn aliases_accessor_context_before_but_not_during_background_work() {
    let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    private readonly IHttpContextAccessor _accessor;
    public Work(IHttpContextAccessor accessor) { _accessor = accessor; }
    public void Start() {
        var context = _accessor.HttpContext;
        Task.Run(() => Use(context));
        Task.Run(() => Use(_accessor.HttpContext));
    }
}
"#;
    let actual = findings(source, "aspnet-background-request-capture");
    assert_eq!(actual.len(), 1);
    assert_eq!(actual[0].line, 9);
}

#[test]
fn requires_request_origin_for_fields_and_keeps_explicit_this_binding() {
    let source = r#"using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Http;
using System.Threading.Tasks;
class Work : ControllerBase {
    private HttpContext independent = new DefaultHttpContext();
    private readonly HttpRequest _request;
    public Work(HttpRequest request) : base() { _request = request; }
    public void Start(Unknown Request) {
        Task.Run(() => Use(independent));
        Task.Run(() => Use(_request));
        Task.Run(() => Use(this.Request));
        Task.Run(() => Use(Request));
    }
}
"#;
    let actual = findings(source, "aspnet-background-request-capture");
    assert_eq!(
        actual
            .iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![10, 11]
    );
}

#[test]
fn rejects_escaped_binding_shadows_and_non_discard_underscore_assignments() {
    for source in [
        "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase { public void Start(Unknown @Request) { Task.Run(() => Use(@Request)); } }",
        "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class @ControllerBase {} class Work : ControllerBase { public void Start() { Task.Run(() => Use(Request)); } }",
        "using Microsoft.AspNetCore.Mvc; using System.Threading.Tasks; class Work : ControllerBase { public void Start() { Task _; _ = Task.Run(() => Use(Request)); _.Wait(); } }",
        "using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Http; using System.Threading.Tasks; class Work : ControllerBase { Unknown @Request; public void Start() { Task.Run(() => Use(@Request)); } }",
    ] {
        assert!(
            findings(source, "aspnet-background-request-capture").is_empty(),
            "{source}"
        );
    }
}
