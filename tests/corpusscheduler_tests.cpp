#include "corpusengine.h"

#include <QtCore/QCoreApplication>
#include <cstdlib>
#include <memory>

using namespace bn_graph_diff;

int main(int argc, char** argv)
{
	QCoreApplication app(argc, argv);
	auto scheduler = std::make_unique<CorpusScheduler>();
	CorpusRunRequest request;
	request.plan.valid = true;
	// An unavailable fixture pair exercises progress and completion without
	// opening a BinaryView or requiring a headless analysis license.
	request.plan.edges.push_back({0, 1});
	int completions = 0;
	QObject::connect(scheduler.get(), &CorpusScheduler::runFinished, &app,
	    [&](CorpusResultRef result) {
		if (scheduler->running() || !result || result->pairs.size() != 1
		    || result->pairs.begin()->second->state != CorpusPairState::Failed)
			std::abort();
		if (++completions == 1)
		{
			if (!scheduler->start(request)) std::abort();
			return;
		}
		scheduler.reset();
		app.quit();
	});
	if (!scheduler->start(request)) return 1;
	QTimer::singleShot(3000, &app, [&]() { app.exit(1); });
	return app.exec();
}
