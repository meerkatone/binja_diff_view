#include "diffrenderlayer.h"

#include <algorithm>

#include "diffcontroller.h"
#include "tokenemphasis.h"

using namespace BinaryNinja;

DiffRenderLayer::DiffRenderLayer() : RenderLayer("Binja Diff Token Emphasis") {}

void DiffRenderLayer::init()
{
	RenderLayer::Register(new DiffRenderLayer(), EnabledByDefaultRenderLayerDefaultEnableState);
}

void DiffRenderLayer::ApplyToFlowGraph(Ref<FlowGraph> graph)
{
	// First apply the line/token rendering below, then tint graph nodes from the
	// controller's ephemeral overlay model. This does not mutate BN analysis
	// highlights and vanishes as soon as the graph is refreshed after Clear.
	RenderLayer::ApplyToFlowGraph(graph);
	DiffController& controller = DiffController::instance();
	for (const auto& node : graph->GetNodes())
	{
		Ref<BasicBlock> block = node->GetBasicBlock();
		const auto& lines = node->GetLines();
		if (!block || lines.empty())
			continue;
		Ref<Function> func = block->GetFunction();
		if (!func)
			continue;
		Ref<BinaryView> view = func->GetView();
		if (!view)
			continue;
		const uint64_t funcStart = func->GetStart();
		if (auto blockStart = controller.overlayBlockStart(view, funcStart, lines))
		{
			if (auto color = controller.colorForBlock(view, funcStart, *blockStart))
				node->SetHighlight(*color);
		}
	}
}

void DiffRenderLayer::ApplyToHighLevelILBody(
    Ref<Function> function, std::vector<LinearDisassemblyLine>& lines)
{
	if (!function)
		return;
	Ref<BinaryView> view = function->GetView();
	if (!view)
		return;
	const uint64_t funcStart = function->GetStart();
	DiffController& controller = DiffController::instance();
	for (auto& linearLine : lines)
	{
		auto& line = linearLine.contents;
		if (auto color = controller.colorForLinearLine(view, funcStart, line.addr, line.instrIndex))
			line.highlight = *color;
		if (auto emphasis = controller.emphasisForLinearLine(view, funcStart, line.addr, line.instrIndex))
			bn_graph_diff::applyTokenEmphasis(line, emphasis->spans);
	}
}

// Linear disassembly ends a block with an empty separator line. It belongs to
// no instruction, so a diff color there would only blur the block boundary.
static bool hasVisibleText(const DisassemblyTextLine& line)
{
	return std::any_of(line.tokens.begin(), line.tokens.end(), [](const InstructionTextToken& token) {
		return token.text.find_first_not_of(" \t") != std::string::npos;
	});
}

void DiffRenderLayer::apply(Ref<BasicBlock> block, std::vector<DisassemblyTextLine>& lines)
{
	if (!block || lines.empty())
		return;
	Ref<Function> func = block->GetFunction();
	if (!func)
		return;
	Ref<BinaryView> view = func->GetView();
	if (!view)
		return;
	const uint64_t funcStart = func->GetStart();
	DiffController& controller = DiffController::instance();
	auto blockStart = controller.overlayBlockStart(view, funcStart, lines);
	if (!blockStart)
		return;
	auto blockColor = controller.colorForBlock(view, funcStart, *blockStart);
	for (size_t lineIndex = 0; lineIndex < lines.size(); lineIndex++)
	{
		auto& line = lines[lineIndex];
		if (!hasVisibleText(line))
			continue;
		if (auto lineColor = controller.colorForLine(
		        view, funcStart, *blockStart, line.addr, line.instrIndex))
			line.highlight = *lineColor;
		else if (blockColor)
			line.highlight = *blockColor;

		if (auto emphasis = controller.emphasisForLine(
		        view, funcStart, *blockStart, line.addr, line.instrIndex))
			bn_graph_diff::applyTokenEmphasis(line, emphasis->spans);
	}
}
